// remote-dev connects Linux targets and exposes authorized development projects.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"remote-dev/internal/workspace"
)

var usage = `remote-dev ` + version + `  Linux device manager and development MCP
  remote-dev demo | version
  remote-dev start|restart [--dir DIR] [--mode auto|systemd|background] [--listen off|ADDR] [--bin-dir DIR] [--ssh-config PATH | --reset-ssh-config]
  remote-dev stop [--dir DIR] [--force] | status | logs | doctor [--host NAME] [--start]
  remote-dev session access NAME --session ID --generation N --access read|write|exec [--conversation ID] [--allow-shared] [--force]
  remote-dev session bind SESSION_ID --from-conversation OLD_ID --generation N --conversation NEW_ID --confirm
  session open / device add: [--conversation ID] [--idle DURATION] [--allow-shared] [--fingerprint SHA256:...]
  session roots: [--conversation ID --session ID --generation N] [--allow-shared]
  remote-dev init --dir DIR [--cert-ttl 720h]
  export REMOTE_DEV_DIR=DIR
  remote-dev hub [--listen 127.0.0.1:9443 | off] [--ssh-config PATH] [--bin-dir DIR]
  remote-dev device add --host NAME [--writable | --exec [--offline 30m]] (--ssh ALIAS | --ip IP --user USER [--port N] (--identity FILE | --password)) [--root api=/srv/api]
  remote-dev device invite --host NAME [--to HOST:PORT] [--ttl 24h] [--out FILE] [--require-approval] [--root api=/srv/api]
  remote-dev device list | pending
  remote-dev device show|remove|revoke|approve|reject|rotate NAME
  remote-dev device update NAME [--root api=/srv/api]
  remote-dev device upgrade NAME [--bin-dir DIR] [--online-id DEVICE_ID]
  remote-dev enroll --dir DIR --invite FILE
  remote-dev reverse --dir DIR
  remote-dev session open --host NAME [--writable | --exec [--offline 30m]] [--root api=/srv/api]
  remote-dev session roots NAME [--force] [--root api=/srv/api]
  remote-dev session list [--all]
  remote-dev session show|close ID
  remote-dev session wait ID [--timeout 15s]
  remote-dev list    -dir ./keys/hub
  remote-dev probe   -dir ./keys/hub -host edge-a
  remote-dev roots   --host NAME
  remote-dev ls      --host NAME --root ALIAS [--path DIR] [--limit N] [--cursor TOKEN]
  remote-dev read    --host NAME --root ALIAS --path FILE [--start-line N] [--end-line N] [--offset N] [--limit BYTES] [--base64] [--hash]
  remote-dev search  --host NAME --root ALIAS --query TEXT [--path DIR] [--regex] [--ignore-case] [--glob PATTERN] [--context N] [--limit N] [--cursor TOKEN]
  remote-dev write|edit --host NAME --root ALIAS --path FILE [--file FILE|-] [--base-hash SHA256]
  remote-dev patch --host NAME --root ALIAS [--file FILE|-] [--hashes JSON]
  remote-dev receipt --host NAME --root ALIAS --op-id ID
  remote-dev exec --host NAME --root ALIAS [--cwd DIR] [--env NAME=value] [--yield-time 10s] [--timeout 0s] [--keep] -- 'command'
  remote-dev task list --host NAME
  remote-dev task status|logs|cancel ID [--stream stdout|stderr] [--offset N | --tail N]
  remote-dev terminal open --host NAME --root ALIAS [--cwd DIR] [--shell bash|sh] [--rows N --cols N]
  remote-dev terminal list --host NAME
  remote-dev terminal run ID [--yield-time 10s] -- COMMAND
  remote-dev terminal write ID [--base64] -- INPUT
  remote-dev terminal read ID [--offset N] [--limit N]
  remote-dev terminal resize ID --rows N --cols N
  remote-dev terminal status|close ID
  remote-dev terminal attach ID [--session SESSION_ID]
  remote-dev git status|scope|changes|list|create|delete|preview|restore --host NAME --root ALIAS [--workspace HANDLE] [--repo DIR] [--checkpoint ID] [--path FILE] [--cursor TOKEN] [--name LABEL] [--confirm --plan DIGEST]
  remote-dev git review-mcp|export --host NAME --root ALIAS [--workspace HANDLE] [--repo DIR] [--state HASH] [--out NEW_FILE]
  remote-dev mcp     -dir ./keys/hub [--check | --cli-session]
  remote-dev worker  (stdio, started via SSH)
Default read-only. --exec grants full system account permissions. Repeat --root to authorize multiple directories.`

var errHubCheck = errors.New("Hub compatibility check failed")

func main() {
	if socket := os.Getenv(askEnv); socket != "" {
		if askpass(socket) != nil {
			os.Exit(1)
		}
		return
	}
	log.SetFlags(log.Ltime)
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if len(os.Args) > 1 && !signal.Ignored(syscall.SIGHUP) {
		switch os.Args[1] {
		case "worker", "reverse", "serve":
			// A foreground terminal hangup must release running jobs. Keep
			// the inherited SIGHUP disposition of background nohup installs.
			signals = append(signals, syscall.SIGHUP)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals...)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		if ctx.Err() != nil {
			if len(os.Args) > 1 {
				switch os.Args[1] {
				case "mcp":
					if !errors.Is(err, errHubCheck) {
						return
					}
					log.Print(err)
				case "hub", "worker", "reverse", "serve":
					return
				case "write", "edit", "patch", "exec", "task", "terminal", "git":
					log.Print(err)
				}
			}
			os.Exit(1)
		}
		if errors.Is(err, errUntrusted) && len(os.Args) > 1 && os.Args[1] == "serve" {
			log.Print(err)
			os.Exit(43)
		}
		if errors.Is(err, errUpgrade) {
			os.Exit(42)
		}
		log.Print(err)
		os.Exit(1)
	}
}

// flag prints the full argument when a Value rejects it. Defer root errors
// until after parsing, so paths never appear in flag diagnostics.
type rootFlags struct {
	specs workspace.Specs
	err   error
}

func (r *rootFlags) register(fs *flag.FlagSet) {
	r.specs = make(workspace.Specs)
	fs.Func("root", "authorized project alias=/absolute/directory, repeatable", func(v string) error {
		if r.err == nil {
			r.err = r.specs.Add(v)
		}
		return nil
	})
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(usage)
		return nil
	}
	op := args[0]
	if op == "--version" || op == "version" {
		fmt.Println(version)
		return nil
	}
	if op == "session" || op == "device" {
		return adminCLI(ctx, op, args[1:])
	}
	if op == "git" {
		return gitCLI(ctx, args[1:])
	}
	if op == "terminal" {
		return terminalCLI(ctx, args[1:])
	}
	if op == "keeper" && len(args) == 1 {
		return serveKeeper(ctx)
	}
	if op == "demo" && len(args) == 1 {
		return demo(ctx)
	}
	switch op {
	case "start", "stop", "restart", "logs", "status", "doctor":
		return serviceCLI(ctx, op, args[1:])
	case "exec", "task", "write", "edit", "patch", "receipt":
		return developmentCLI(ctx, op, args[1:])
	}
	if op == "roots" || op == "ls" || op == "read" || op == "search" {
		return workspaceCLI(ctx, op, args[1:])
	}
	if op == "worker" && len(args) == 1 {
		// A broken stdout must go through normal cleanup. SIGPIPE can
		// also come from a local keeper socket, so rely on the actual
		// stdio errors to detect the end of this SSH connection.
		brokenPipe := make(chan os.Signal, 1)
		signal.Notify(brokenPipe, syscall.SIGPIPE)
		defer signal.Stop(brokenPipe)
		return stdioWorker(ctx, os.Stdin, os.Stdout)
	}
	var dir, host, listen, config, invite, binDir, serviceID string
	var life time.Duration
	var checkHub, serviceLog, useCLI bool
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	def := os.Getenv("REMOTE_DEV_DIR")
	if op == "reverse" || op == "init" || op == "enroll" || op == "serve" {
		def = ""
	}
	fs.StringVar(&dir, "dir", def, "private identity directory")
	switch op {
	case "hub":
		fs.StringVar(&serviceID, "service-id", "", "managed start identifier")
		fs.BoolVar(&serviceLog, "service-log", false, "log to private hub.log")
		fs.StringVar(&listen, "listen", "127.0.0.1:9443", "reverse listener address or off")
		fs.StringVar(&config, "ssh-config", "", "OpenSSH configuration")
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		fs.StringVar(&binDir, "bin-dir", filepath.Dir(filepath.Dir(exe)), "release directory")
	case "init":
		fs.DurationVar(&life, "cert-ttl", defaultLife, "device certificate validity")
	case "enroll":
		fs.StringVar(&invite, "invite", "", "invitation file")
	case "probe":
		fs.StringVar(&host, "host", "", "online target")
	case "mcp":
		fs.BoolVar(&useCLI, "cli-session", false, "explicitly share the local CLI session with this trusted operator")
		fs.BoolVar(&checkHub, "check", false, "verify the Hub handshake and version, then exit")
	case "reverse", "serve", "list":
	default:
		return errors.New(usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if dir == "" || fs.NArg() != 0 {
		return errors.New(usage)
	}
	dir, err := privateDirPath(dir, op == "init")
	if err != nil {
		return err
	}
	switch op {
	case "init":
		return initHub(dir, life)
	case "hub":
		if listen == "" {
			return errors.New("need listener or off")
		}
		if serviceLog {
			if e := checkDir(dir); e != nil {
				return e
			}
			f, e := logFile(dir, os.O_WRONLY|os.O_APPEND|os.O_CREATE)
			if e != nil {
				return e
			}
			defer f.Close()
			log.SetOutput(f)
			defer log.SetOutput(os.Stderr)
		}
		binDir, err = deploymentPath(binDir)
		if err != nil {
			return err
		}
		h, err := startInstance(context.WithoutCancel(ctx), dir, listen, config, binDir, serviceID)
		if err != nil {
			if serviceLog {
				log.Printf("Hub startup failed: %v", err)
			}
			return err
		}
		defer h.close()
		log.Printf("local MCP socket=%s", h.local.Addr())
		if h.ingress != nil {
			log.Printf("reverse mTLS listener=%s", h.ingress.Addr())
		}
		select {
		case <-ctx.Done():
		case <-h.stopRequested:
		}
		return nil
	case "enroll":
		var inv invitation
		if invite == "-" {
			err = json.NewDecoder(io.LimitReader(os.Stdin, 16384)).Decode(&inv)
		} else {
			err = loadJSON(invite, &inv)
		}
		if err != nil {
			return err
		}
		return installWorker(ctx, dir, inv)
	case "reverse":
		return supervise(ctx, dir)
	case "serve":
		return serveReverse(ctx, dir)
	case "mcp":
		if !checkHub && useCLI {
			c, e := localConn(ctx, dir)
			if e != nil {
				return e
			}
			return pipeStdio(ctx, c)
		}
		if !checkHub {
			return stdio(ctx, dir)
		}
		if err := checkCompatibility(ctx, dir); err != nil {
			return fmt.Errorf("%w: %w", errHubCheck, err)
		}
		return nil
	}
	c, err := localConn(ctx, dir)
	if err != nil {
		return err
	}
	defer c.Close()
	session, err := dialMCP(ctx, stream(c))
	if err != nil {
		return err
	}
	defer session.Close()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if op == "list" {
		inv, err := allHosts(ctx, session)
		if err != nil {
			return err
		}
		return enc.Encode(inv)
	}
	if !validName.MatchString(host) {
		return errors.New("invalid or missing -host")
	}
	out, err := invoke[status](ctx, session, "probe", target{host})
	if err != nil {
		return err
	}
	return enc.Encode(out)
}

func checkCompatibility(ctx context.Context, dir string) error {
	for _, name := range []string{socketName, dialogSocket} {
		if err := checkGateway(ctx, dir, name); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}
func checkGateway(ctx context.Context, dir, name string) error {
	conn, err := dialLocalSocket(ctx, dir, name)
	if err != nil {
		return err
	}
	defer conn.Close()
	if name == dialogSocket {
		var proof [32]byte
		rand.Read(proof[:])
		conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err = conn.Write(proof[:])
		clear(proof[:])
		if err != nil {
			return err
		}
		conn.SetWriteDeadline(time.Time{})
	}
	session, err := dialMCP(ctx, stream(conn))
	if err != nil {
		return err
	}
	defer session.Close()
	info := session.InitializeResult().ServerInfo
	if info == nil || info.Name != "remote-dev-gateway" || info.Version != version {
		return errors.New("incompatible remote-dev Hub version")
	}
	return ctx.Err()
}
