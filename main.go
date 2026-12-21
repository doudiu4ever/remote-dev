// remote-dev connects Linux targets and exposes authorized read-only projects.
package main

import (
	"context"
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

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"remote-dev/internal/workspace"
)

var usage = `remote-dev ` + version + `  Linux device manager and read-only MCP
  remote-dev demo | version
  remote-dev init --dir DIR [--cert-ttl 720h]
  export REMOTE_DEV_DIR=DIR
  remote-dev hub [--listen 127.0.0.1:9443 | off] [--ssh-config PATH] [--bin-dir DIR]
  remote-dev device add --host NAME (--ssh ALIAS | --ip IP --user USER [--port N] (--identity FILE | --password)) [--root api=/srv/api]
  remote-dev device invite --host NAME [--to HOST:PORT] [--ttl 24h] [--out FILE] [--require-approval] [--root api=/srv/api]
  remote-dev device list | pending
  remote-dev device show|remove|revoke|approve|reject|rotate NAME
  remote-dev device update NAME [--root api=/srv/api]
  remote-dev device upgrade NAME [--bin-dir DIR]
  remote-dev enroll --dir DIR --invite FILE
  remote-dev reverse --dir DIR
  remote-dev session open --host NAME [--root api=/srv/api]
  remote-dev session roots NAME [--root api=/srv/api]
  remote-dev session list [--all]
  remote-dev session show|close ID
  remote-dev session wait ID [--timeout 15s]
  remote-dev list    -dir ./keys/hub
  remote-dev probe   -dir ./keys/hub -host edge-a
  remote-dev roots   --host NAME
  remote-dev ls      --host NAME --root ALIAS [--path DIR] [--limit N] [--cursor TOKEN]
  remote-dev read    --host NAME --root ALIAS --path FILE [--start-line N] [--end-line N] [--offset N] [--limit BYTES] [--base64]
  remote-dev search  --host NAME --root ALIAS --query TEXT [--path DIR] [--regex] [--ignore-case] [--glob PATTERN] [--context N] [--limit N] [--cursor TOKEN]
  remote-dev mcp     -dir ./keys/hub
  remote-dev worker  (stdio, started via SSH)
All MCP tools are read-only. Repeat --root to authorize multiple directories.`

func main() {
	if socket := os.Getenv(askEnv); socket != "" {
		if askpass(socket) != nil {
			os.Exit(1)
		}
		return
	}
	log.SetFlags(log.Ltime)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		if ctx.Err() != nil {
			if len(os.Args) > 1 {
				switch os.Args[1] {
				case "hub", "worker", "reverse", "serve", "mcp":
					return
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
	if op == "demo" && len(args) == 1 {
		return demo(ctx)
	}
	if op == "roots" || op == "ls" || op == "read" || op == "search" {
		return workspaceCLI(ctx, op, args[1:])
	}
	if op == "worker" && len(args) == 1 {
		return worker(ctx, &mcp.StdioTransport{MaxLineLength: maxFrame}, nil)
	}
	var dir, host, listen, config, invite, binDir string
	var life time.Duration
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	def := os.Getenv("REMOTE_DEV_DIR")
	if op == "reverse" || op == "init" || op == "enroll" || op == "serve" {
		def = ""
	}
	fs.StringVar(&dir, "dir", def, "private identity directory")
	switch op {
	case "hub":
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
	case "reverse", "serve", "list", "mcp":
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
		h, err := startHub(ctx, dir, listen, config, binDir)
		if err != nil {
			return err
		}
		defer h.close()
		log.Printf("local MCP socket=%s", h.local.Addr())
		if h.ingress != nil {
			log.Printf("reverse mTLS listener=%s", h.ingress.Addr())
		}
		<-ctx.Done()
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
		return stdio(ctx, dir)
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
