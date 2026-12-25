package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"remote-dev/internal/checkpoint"
	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

// State is owned by the granted Worker, not the requesting MCP transport.
type development struct {
	minStart    atomic.Uint64 // reset when a new keeper owner supersedes in-flight calls
	keep        keeperClient
	terminals   *jobs.Terminals
	access      string
	cancel      context.CancelFunc
	tasks       jobs.Manager
	edits       chan struct{}
	sharedEdits chan struct{}
	patches     checkpoint.Pages
	uploadSlots chan struct{}
	uploads     map[string]*transfer
	ops         sync.Mutex // pending IDs, completed receipts and upload map changes
	receipts    []receipt
	pending     map[string]bool
}

func newDevelopment(parent context.Context, access string) *development {
	ctx, cancel := context.WithCancel(parent)
	return &development{
		access: access, edits: make(chan struct{}, 1), uploadSlots: make(chan struct{}, 4),
		tasks: jobs.Manager{Lifetime: ctx}, cancel: cancel,
	}
}

// Cross-conversation serialization only covers actual project mutations.
func (d *development) projectQueue() chan struct{} {
	if d.sharedEdits != nil {
		return d.sharedEdits
	}
	return d.edits
}

// A rejected root switch must leave both sets of logs readable.
func (d *development) stop(ctx context.Context) error {
	if err := d.tasks.StopContext(ctx); err != nil {
		return err
	}
	if err := d.keep.stop(ctx); err != nil {
		return err
	}
	d.tasks.DiscardLogs()
	return nil
}

// A permanent revocation releases records even on failure.
func (d *development) revoke() error {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout*3/4)
	defer cancel()
	err := d.stop(ctx)
	if err != nil {
		d.tasks.DiscardLogs()
	}
	d.release()
	return err
}

// Only release once a replacement has succeeded or the grant was revoked.
func (d *development) release() {
	d.keep.closeOwner(true)
	d.cancel()
	d.edits <- struct{}{}
	defer func() { <-d.edits }()
	for _, u := range d.uploads {
		u.close()
	}
	d.uploads = nil
	d.patches.Reset()
	d.receipts = nil
}

type projectRef struct {
	Workspace string `json:"workspace"`
	Host      string `json:"host,omitempty"`
}
type operation struct {
	projectRef
	ID string `json:"op_id" jsonschema:"Fresh operation ID (1-64 letters, digits, dash or underscore); retain for reconciliation"`
}
type mutationRequest struct {
	operation
	workspace.Mutation
}
type commandRequest struct {
	operation
	jobs.Command
}
type uploadRequest struct {
	operation
	editPart
}
type editPart struct {
	Tool   string `json:"tool"`
	Hash   string `json:"sha256"`
	Size   int    `json:"size"`
	Offset int    `json:"offset"`
	Data   string `json:"data"`
}
type devCall struct {
	StartGeneration uint64                `json:"start_generation,omitempty"`
	Terminal        *jobs.TerminalRequest `json:"terminal,omitempty"`
	Tool            string                `json:"tool"`
	Workspace       string                `json:"workspace"`
	ID              string                `json:"op_id,omitempty"`
	Mutation        *workspace.Mutation   `json:"mutation,omitempty"`
	Command         *jobs.Command         `json:"command,omitempty"`
	Part            *editPart             `json:"part,omitempty"`
	Query           *jobs.Query           `json:"query,omitempty"`
}

func (c devCall) retainedStart() bool {
	return c.Tool == "exec_command" && c.Command != nil && c.Command.Keep ||
		c.Tool == "terminal" && c.Terminal != nil && c.Terminal.Action == "open"
}

func (c devCall) cancellation() bool {
	return c.Tool == "cancel_task" || c.Tool == "terminal" && c.Terminal != nil && c.Terminal.Action == "close"
}

func (c devCall) receiptHash() string {
	c.StartGeneration = 0 // transport metadata, not part of the original operation
	input, _ := json.Marshal(c)
	return digest(input)
}

type devResult struct {
	Terminal  *jobs.TerminalReply       `json:"terminal,omitempty"`
	Terminals *[]jobs.TerminalStatus    `json:"terminals,omitempty"`
	ID        string                    `json:"op_id,omitempty"`
	Error     string                    `json:"error,omitempty"`
	Next      int                       `json:"next_offset,omitempty"`
	Edit      *workspace.MutationResult `json:"edit,omitempty"`
	Task      *jobs.Output              `json:"task,omitempty"`
	Tasks     *[]jobs.Status            `json:"tasks,omitempty"`
}

type receipt struct {
	workspace, id, hash string
	validUntil          time.Time
	out                 devResult
}
type transfer struct {
	slots        chan struct{}
	tool, hash   string
	size, offset int
	f            *os.File
	timer        *time.Timer
}

func (u *transfer) close() {
	if u.timer != nil {
		u.timer.Stop()
	}
	u.f.Close()
	<-u.slots
}

const partSize = 24 << 10
const uploadLimit = 2 * workspace.MaxEdit

// encoding/json replaces lone UTF-16 surrogates with U+FFFD. Check the
// original escapes before allowing a decoded path or replacement to be used.
// The JSON decoder remains responsible for all other syntax.
func validJSONText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	unit := func(b []byte) (rune, bool) {
		if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(string(b[2:6]), 16, 16)
		return rune(v), err == nil
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		u, ok := unit(data[i:])
		if !ok {
			i++ // Includes an escaped backslash followed by literal text.
			continue
		}
		i += 5
		if utf16.IsSurrogate(u) {
			v, ok := unit(data[i+1:])
			if !ok || utf16.DecodeRune(u, v) == utf8.RuneError {
				return false
			}
			i += 6
		}
	}
	return true
}

// Check keys before encoding/json can merge repeated fields into earlier
// slice elements. File paths and environment keys are case-sensitive.
var requestField = regexp.MustCompile("^[a-z_][a-z0-9_]*$")

func validRequestJSON(data []byte, scope string) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	if !scanRequestValue(dec, 0, scope) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

// Bound both the number of keys and array elements before allocating the
// destination. The deepest input is a mutation, its array and a replacement.
func scanRequestValue(dec *json.Decoder, depth int, scope string) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, nested := tok.(json.Delim)
	if scope == "hashes" && delim != '{' {
		return false
	}
	if !nested {
		return true
	}
	if depth >= 3 || (delim != '{' && delim != '[') {
		return false
	}
	seen := make(map[string]bool)
	mapKeys := scope == "hashes" || scope == "env"
	for n := 0; dec.More(); n++ {
		if scope != "env" && n >= workspace.MaxActions {
			return false
		}
		child := ""
		if delim == '{' {
			token, err := dec.Token()
			name, ok := token.(string)
			if err != nil || !ok || seen[name] || (!mapKeys && !requestField.MatchString(name)) {
				return false
			}
			seen[name] = true
			if !mapKeys && (name == "hashes" || (scope == "exec_command" && name == "env")) {
				child = name
			}
		}
		if !scanRequestValue(dec, depth+1, child) {
			return false
		}
	}
	_, err = dec.Token()
	return err == nil
}

func decodeJSON(data []byte, dst any) error {
	scope := ""
	if _, hashes := dst.(*map[string]string); hashes {
		scope = "hashes"
	}
	if !validJSONText(data) || !validRequestJSON(data, scope) {
		return workspace.ErrEdit
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return workspace.ErrEdit
	}
	return nil
}

func (p editPart) bytes() ([]byte, error) {
	if p.Tool != "write_file" && p.Tool != "apply_patch" && p.Tool != "edit_file" || !workspace.IsHash(p.Hash) || p.Size < 1 || p.Size > uploadLimit || p.Offset < 0 || len(p.Data) > base64.StdEncoding.EncodedLen(partSize) {
		return nil, workspace.ErrEdit
	}
	data, e := base64.StdEncoding.Strict().DecodeString(p.Data)
	if e != nil || len(data) == 0 || p.Offset > p.Size-len(data) {
		return nil, workspace.ErrEdit
	}
	return data, nil
}

// Callers hold edits. Only map membership is shared with terminal preflight.
func (d *development) unregisterUpload(key string) {
	d.ops.Lock()
	defer d.ops.Unlock()
	delete(d.uploads, key)
}

func (d *development) accept(key string, p editPart) (*workspace.Mutation, int, error) {
	data, e := p.bytes()
	if e != nil {
		return nil, 0, e
	}
	u := d.uploads[key]
	if u == nil {
		if p.Offset != 0 {
			return nil, 0, workspace.ErrConflict
		}
		select {
		case d.uploadSlots <- struct{}{}:
		default:
			return nil, 0, workspace.ErrBusy
		}
		f, e := os.CreateTemp("", "remote-dev-edit-")
		if e != nil {
			<-d.uploadSlots
			return nil, 0, e
		}
		if e = os.Remove(f.Name()); e != nil {
			f.Close()
			<-d.uploadSlots
			return nil, 0, e
		}
		u = &transfer{slots: d.uploadSlots, tool: p.Tool, hash: p.Hash, size: p.Size, f: f}
		d.ops.Lock()
		if d.uploads == nil {
			d.uploads = make(map[string]*transfer)
		}
		d.uploads[key] = u
		d.ops.Unlock()
	}
	if u.tool != p.Tool || u.hash != p.Hash || u.size != p.Size || u.offset != p.Offset {
		return nil, 0, workspace.ErrConflict
	}
	if _, e = u.f.Write(data); e != nil {
		d.unregisterUpload(key)
		u.close()
		return nil, 0, e
	}
	u.offset += len(data)
	if u.offset < u.size {
		// A timer from the preceding part may already be queued behind the lock.
		if u.timer != nil {
			u.timer.Stop()
		}
		offset := u.offset
		u.timer = time.AfterFunc(2*time.Minute, func() {
			d.edits <- struct{}{}
			defer func() { <-d.edits }()
			if d.uploads[key] == u && u.offset == offset {
				d.unregisterUpload(key)
				u.close()
			}
		})
		return nil, u.offset, nil
	}
	d.unregisterUpload(key)
	defer u.close()
	b := make([]byte, u.size)
	if _, e = u.f.ReadAt(b, 0); e != nil || workspace.Hash(b) != u.hash {
		return nil, 0, workspace.ErrConflict
	}
	var m workspace.Mutation
	if err := decodeJSON(b, &m); err != nil {
		return nil, 0, err
	}
	return &m, 0, nil
}

var operationID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func validTaskID(s string) bool {
	parts := strings.Split(s, ".")
	return len(parts) == 3 && validName.MatchString(parts[0]) && tokenPattern.MatchString(parts[1]) && tokenPattern.MatchString(parts[2])
}

func allowed(access, op string) bool {
	switch op {
	case "write_file", "edit_file", "apply_patch", "upload_edit", "operation_status":
		return access == accessWrite || access == accessExec
	case "terminal", "exec_command", "list_tasks", "task_status", "task_logs", "cancel_task":
		return access == accessExec
	}
	return false
}

func (d *development) dispatch(ctx context.Context, root *os.Root, alias string, c devCall) (devResult, error) {
	var out devResult
	if !allowed(d.access, c.Tool) {
		return out, workspace.ErrAccess
	}
	if (c.retainedStart() || c.Tool == "exec_command") && c.StartGeneration < d.minStart.Load() {
		return out, workspace.ErrBusy
	}
	switch c.Tool {
	case "terminal":
		if c.Terminal == nil || d.keep.Key == "" && d.terminals == nil {
			return out, workspace.ErrAccess
		}
		if c.Terminal.Action == "list" {
			list := []jobs.TerminalStatus{}
			if d.terminals != nil {
				list = d.terminals.List()
			} else if d.keep.active() {
				return d.keep.execute(ctx, alias, c)
			}
			return devResult{Terminals: &list}, nil
		}
		if !c.Terminal.Valid() {
			return out, jobs.ErrTerminal
		}
		if c.Terminal.Action == "read" || c.Terminal.Action == "status" {
			return d.terminalCall(ctx, root, alias, c)
		}
	case "list_tasks":
		list := d.tasks.List()
		if d.keep.active() {
			kept, err := d.keep.execute(ctx, alias, c)
			if err != nil {
				return out, err
			}
			if kept.Tasks == nil {
				return out, errLost
			}
			list = append(list, (*kept.Tasks)...)
		}
		out.Tasks = &list
		return out, nil
	case "task_status", "task_logs", "cancel_task":
		if c.Query != nil && d.keep.Key != "" && strings.HasPrefix(c.Query.ID, d.keep.prefix(alias)+".") {
			return d.keep.execute(ctx, alias, c)
		}
		if c.Query == nil || !validTaskID(c.Query.ID) || !strings.HasPrefix(c.Query.ID, c.Workspace+".") {
			return out, jobs.ErrMissing
		}
		status, err := d.tasks.Query(*c.Query, c.Tool)
		if err != nil {
			return out, err
		}
		out.Task = &status
		return out, nil
	}
	if !operationID.MatchString(c.ID) {
		return out, workspace.ErrEdit
	}
	out.ID = c.ID
	persistent := c.Tool == "terminal" || c.Command != nil && c.Command.Keep
	// File operations still serialize preflight and commit across aliases.
	// PTYs, retained launches and their receipts use only a short ID lock.
	if !persistent && !(c.Tool == "operation_status" && (d.terminals != nil || d.keep.Key != "")) {
		select {
		case d.edits <- struct{}{}:
			defer func() { <-d.edits }()
		case <-ctx.Done():
			return out, ctx.Err()
		case <-d.tasks.Lifetime.Done():
			return out, workspace.ErrAccess
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if d.tasks.Lifetime.Err() != nil {
		return out, workspace.ErrAccess
	}
	key := c.Workspace + "/" + c.ID
	record := receipt{workspace: c.Workspace, id: c.ID, hash: c.receiptHash()}
	if cached, err := d.reserveOperation(key, record, c.Tool); err != nil || cached != nil {
		if cached != nil {
			return *cached, nil
		}
		if err == errUnknownOp && d.keep.active() {
			return d.keep.execute(ctx, alias, c)
		}
		return out, err
	}
	defer func() {
		d.ops.Lock()
		defer d.ops.Unlock()
		delete(d.pending, key)
		if !record.validUntil.IsZero() {
			if len(d.receipts) == 128 {
				d.receipts = append(d.receipts[:0], d.receipts[1:]...)
			}
			d.receipts = append(d.receipts, record)
		}
	}()
	if !persistent && d.keep.active() {
		_, e := d.keep.execute(ctx, alias, devCall{Tool: "operation_status", ID: c.ID})
		if e == nil {
			return out, workspace.ErrConflict
		}
		if !errors.Is(e, errUnknownOp) {
			return out, e
		}
	}
	if d.sharedEdits != nil && (c.Tool == "upload_edit" || c.Tool == "write_file" || c.Tool == "edit_file" || c.Tool == "apply_patch") {
		select {
		case d.sharedEdits <- struct{}{}:
			defer func() { <-d.sharedEdits }()
		case <-ctx.Done():
			return out, ctx.Err()
		}
	}
	if c.Tool == "upload_edit" {
		if c.Part == nil {
			return out, workspace.ErrEdit
		}
		m, n, e := d.accept(key, *c.Part)
		if e != nil {
			return out, e
		}
		if m == nil {
			out.Next = n
			return out, nil
		}
		c.Tool = c.Part.Tool
		c.Mutation = m
	}
	if c.Tool == "terminal" || c.Tool == "exec_command" {
		result, err := d.execute(ctx, root, alias, c)
		if err != nil || persistent && d.terminals == nil {
			return result, err
		}
		out = result
	} else {
		if c.Mutation == nil {
			return out, workspace.ErrEdit
		}
		res, err := workspace.Apply(ctx, root, c.Tool, *c.Mutation)
		if err != nil {
			return out, err
		}
		out.Edit = &res
	}
	record.out, record.validUntil = out, time.Now().Add(30*time.Minute)
	return out, nil
}

func (d *development) reserveOperation(key string, want receipt, tool string) (*devResult, error) {
	d.ops.Lock()
	defer d.ops.Unlock()
	if d.pending[key] {
		return nil, workspace.ErrBusy
	}
	for _, r := range d.receipts {
		if r.workspace == want.workspace && r.id == want.id && time.Now().Before(r.validUntil) {
			if tool == "operation_status" || r.hash == want.hash {
				return &r.out, nil
			}
			return nil, workspace.ErrConflict
		}
	}
	if tool == "operation_status" {
		return nil, errUnknownOp
	}
	if tool != "upload_edit" && d.uploads[key] != nil {
		return nil, workspace.ErrConflict
	}
	if d.pending == nil {
		d.pending = make(map[string]bool)
	}
	d.pending[key] = true
	return nil, nil
}

func (d *development) execute(ctx context.Context, root *os.Root, alias string, c devCall) (devResult, error) {
	if c.Tool == "terminal" {
		return d.terminalCall(ctx, root, alias, c)
	}
	if c.Command == nil {
		return devResult{}, jobs.ErrInvalid
	}
	if c.Command.Keep && d.terminals == nil {
		if d.keep.Key == "" {
			return devResult{}, workspace.ErrAccess
		}
		return d.keep.execute(ctx, alias, c)
	}
	status, err := d.tasks.Start(ctx, root, c.Workspace, alias, *c.Command)
	if err != nil {
		return devResult{}, err
	}
	return devResult{ID: c.ID, Task: &status}, nil
}

var errUnknownOp = errors.New("no operation receipt in this workspace; verify remote state")

func safeDevError(err error) error {
	for _, e := range []error{errLost, errUncertain, jobs.ErrInput, jobs.ErrTerminal, jobs.ErrShell, jobs.ErrPreparing, jobs.ErrAttached, jobs.ErrFull, jobs.ErrInvalid, jobs.ErrMissing, jobs.ErrStart, jobs.ErrWait, jobs.ErrStop, errUnknownOp} {
		if err.Error() == e.Error() {
			return e
		}
	}
	return workspace.SafeError(err)
}
func registerWorkerDevelopment(s *mcp.Server, w *projects) {
	mcp.AddTool(s, &mcp.Tool{Name: "develop", Description: "Perform a scoped operation under the current grant."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in workerRequest[devCall]) (*mcp.CallToolResult, devResult, error) {
			w := w.forGrant(in.Grant)
			slots := w.slots.regular
			if in.Input.cancellation() {
				slots = w.slots.cancellation
			}
			out, err := projectCall(ctx, w, slots, in, func(ctx context.Context, root *os.Root, call devCall) (devResult, error) {
				return w.dev.dispatch(ctx, root, in.Root, call)
			})
			if err != nil {
				return nil, devResult{Error: safeDevError(err).Error()}, nil
			}
			return nil, out, nil
		})
}

type devReply = result[devResult]

var decodeDevelopment = workspace.StructuredDecoder[devResult]()

func (r *registry) callDev(ctx context.Context, loc projectRef, c devCall) (devReply, error) {
	var zero devReply
	l, w, err := r.resolve(workspace.Location{Workspace: loc.Workspace, Host: loc.Host})
	if err != nil {
		return zero, err
	}
	if c.retainedStart() || c.Tool == "exec_command" {
		l.starts.Add(1)
		defer l.starts.Add(-1)
		c.StartGeneration = l.startGeneration.Load()
		if l.upgrading.Load() || r.get(w.Host) != l {
			return zero, workspace.ErrBusy
		}
	}
	if !allowed(w.Access, c.Tool) {
		return zero, workspace.ErrAccess
	}
	c.Workspace = w.Workspace
	req := workerRequest[devCall]{l.grant, w.Root, c}
	if workspace.EncodedSize(req) > maxFrame-1024 {
		return zero, errors.New("request too large; use upload_edit for edits")
	}
	risk := c.ID != "" && c.Tool != "operation_status"
	if c.Query == nil && c.Tool != "list_tasks" && c.Tool != "terminal" && !operationID.MatchString(c.ID) {
		return zero, workspace.ErrEdit
	}
	activity := admittedCall
	if c.Tool == "operation_status" || c.Query != nil || c.Terminal != nil && c.Terminal.ID != "" {
		activity = lookupCall
		if c.cancellation() || c.Terminal != nil && c.ID != "" {
			activity = mutationByID
		}
	}
	kind, slots := pendingRequest, l.workspaceCalls
	if c.cancellation() {
		kind, slots = cancelRequest, l.cancelCalls
	}
	release, err := r.admitLink(ctx, w.Host, l, kind)
	if err != nil {
		return zero, err
	}
	defer release()
	raw, err := l.callWithSlots(ctx, "develop", req, slots, activity)
	if errors.Is(err, workspace.ErrBusy) {
		// Admission failed before the request was sent.
		return zero, err
	}
	data, decodeErr := decodeDevelopment(raw)
	if err != nil || r.get(w.Host) != l || decodeErr != nil {
		if risk {
			return zero, fmt.Errorf("outcome_unknown op_id=%s; verify before retrying", c.ID)
		}
		if c.Tool == "cancel_task" {
			return zero, fmt.Errorf("outcome_unknown task_id=%s", c.Query.ID)
		}
		return zero, errors.New("workspace or response unavailable")
	}
	if !validDevResult(l, w, c, data) || workspace.EncodedSize(devReply{w, data}) > workspace.MaxResult {
		if risk {
			return zero, fmt.Errorf("outcome_unknown op_id=%s; invalid response", c.ID)
		}
		if c.Tool == "cancel_task" {
			return zero, fmt.Errorf("outcome_unknown task_id=%s", c.Query.ID)
		}
		return zero, errors.New("invalid development response")
	}
	if data.Error != "" {
		err := safeDevError(errors.New(data.Error))
		if risk && (err == errUncertain || err == jobs.ErrInput) {
			return zero, fmt.Errorf("op_id=%s %w", c.ID, err)
		}
		return zero, err
	}
	if activity != admittedCall && l.activity != nil {
		l.activity.touch()
	}
	return devReply{w, data}, nil
}
func validDevResult(l *link, w handleInfo, c devCall, d devResult) bool {
	if d.Error != "" {
		return d.Terminal == nil && d.Terminals == nil && d.ID == "" && d.Task == nil && d.Tasks == nil && d.Edit == nil && d.Next == 0
	}
	if c.ID != d.ID || d.Next < 0 {
		return false
	}
	// Only one result kind may acknowledge a request.
	kinds := 0
	for _, present := range []bool{d.Terminal != nil, d.Terminals != nil, d.Task != nil, d.Tasks != nil, d.Edit != nil, d.Next > 0} {
		if present {
			kinds++
		}
	}
	if kinds != 1 {
		return false
	}
	if c.Tool == "terminal" {
		return validTerminalResult(l, w, c, d)
	}
	if c.Tool == "operation_status" && d.Terminal != nil {
		t := d.Terminal
		return l.recovery != nil && t.Root == w.Root && validTaskID(t.ID) && strings.HasPrefix(t.ID, l.recovery.prefix(t.Root)+".") && t.Valid(jobs.TerminalRequest{})
	}
	if d.Terminal != nil || d.Terminals != nil {
		return false
	}
	if c.Tool == "list_tasks" {
		if d.Tasks == nil {
			return false
		}
		for _, t := range *d.Tasks {
			handle, ok := l.workspaces[t.Root]
			if !ok || !t.Valid() || !validTaskID(t.ID) || !l.taskMatches(handle, t) {
				return false
			}
		}
		return true
	}
	if d.Task != nil {
		return (c.Tool == "exec_command" || c.Tool == "operation_status" || c.Query != nil) && validTaskID(d.Task.ID) &&
			l.taskMatches(w, d.Task.Status) && (c.Command == nil || c.Command.Keep == d.Task.Keep) && d.Task.Root == w.Root && (c.Query == nil || c.Query.ID == d.Task.ID) && d.Task.ValidFor(c.Tool, c.Query)
	}
	if c.Command != nil || c.Query != nil {
		return false
	}
	op := c.Tool
	if c.Part != nil {
		part, err := c.Part.bytes()
		if err != nil {
			return false
		}
		end := c.Part.Offset + len(part)
		if end < c.Part.Size {
			return d.Next == end
		}
		op = c.Part.Tool
	}
	return workspace.ValidMutationResult(op, c.Mutation, d.Edit)
}
