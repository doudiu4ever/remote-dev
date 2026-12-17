// remote-dev is a read-only transport experiment. No remote command or file tool is exposed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const usage = `remote-dev ` + version + `   Linux SSH and reverse mTLS sessions
  remote-dev demo
  remote-dev init    -dir ./keys -hosts edge-a,edge-b
  remote-dev hub     -dir ./keys/hub [-listen 127.0.0.1:9443 | off] [-ssh build=dev-alias] [-ssh-config PATH]
  remote-dev reverse -dir ./keys/edge-a -to 127.0.0.1:9443
  export REMOTE_DEV_DIR=./keys/hub
  remote-dev session open --host build --ssh my-alias [--worker /opt/remote-dev]
  remote-dev session open --host edge-a --reverse
  remote-dev session list [--all]
  remote-dev session show ID
  remote-dev session wait ID [--timeout 15s]
  remote-dev session close ID
  remote-dev list    -dir ./keys/hub
  remote-dev probe   -dir ./keys/hub -host edge-a
  remote-dev mcp     -dir ./keys/hub
  remote-dev worker  (stdio, started via SSH)
The two MCP tools list_hosts and probe are read-only. No install or auto-start.`

func main() {
	log.SetFlags(log.Ltime)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && ctx.Err() == nil && !errors.Is(err, flag.ErrHelp) {
		log.Print(err)
		os.Exit(1)
	}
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
	if op == "session" {
		return sessionCLI(ctx, args[1:])
	}
	if op == "demo" && len(args) == 1 {
		return demo(ctx)
	}
	if op == "worker" && len(args) == 1 {
		return worker(ctx, &mcp.StdioTransport{MaxLineLength: maxFrame})
	}
	var dir, hosts, host, listen, to, config string
	ss := forwards{}
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	defaultDir := os.Getenv("REMOTE_DEV_DIR")
	if op == "init" || op == "reverse" {
		defaultDir = ""
	}
	fs.StringVar(&dir, "dir", defaultDir, "private identity directory")
	switch op {
	case "hub":
		fs.StringVar(&listen, "listen", "127.0.0.1:9443", "bind address for reverse mTLS or off")
		fs.Var(ss, "ssh", "host=ssh-alias, repeatable")
		fs.StringVar(&config, "ssh-config", "", "OpenSSH client configuration")
	case "init":
		fs.StringVar(&hosts, "hosts", "edge", "comma-separated reverse host names")
	case "reverse":
		fs.StringVar(&to, "to", "", "hub host:port")
	case "probe":
		fs.StringVar(&host, "host", "", "online target")
	case "list", "mcp":
	default:
		return errors.New(usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if dir == "" || fs.NArg() != 0 {
		return errors.New(usage)
	}
	switch op {
	case "init":
		if err := initKeys(dir, strings.Split(hosts, ",")); err != nil {
			return err
		}
		fmt.Println("Test credentials created. Valid for 7 days. Only distribute each node's own directory.")
		return nil
	case "hub":
		if listen == "" {
			return errors.New("need a listen address or off")
		}
		h, err := startHub(ctx, dir, listen, config, ss)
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
	case "reverse":
		if to == "" {
			return errors.New("missing -to")
		}
		return reverse(ctx, dir, to)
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
		inv, err := invoke[inventory](ctx, session, "list_hosts", empty{})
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
