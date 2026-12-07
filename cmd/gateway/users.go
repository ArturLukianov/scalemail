package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"scalemail/internal/auth"
	"scalemail/internal/config"
	"scalemail/internal/store"
)

const userUsage = `usage: gateway -config FILE user COMMAND

commands:
  add NAME [--role admin|operator|observer]   create a user (default role observer)
  list                                        list users
  passwd NAME                                 set a user's password
  role NAME ROLE                              change a user's role
  disable NAME                                disable a user and end their sessions
  enable NAME                                 enable a user
  delete NAME                                 delete a user

Passwords are read from the terminal (twice, not echoed) or, when stdin is
not a terminal, from the first line of stdin. Never from arguments.
`

// cliActor is the user name the audit log records for the command line.
const cliActor = "(cli)"

// newAuth builds the authentication service of the configuration.
func newAuth(cfg *config.Config, db *store.DB, log *slog.Logger) (*auth.Service, error) {
	return auth.New(db, auth.Config{
		Mode:        cfg.Auth.Mode,
		IdleTimeout: cfg.Auth.IdleTimeout,
		MaxLifetime: cfg.Auth.MaxLifetime,
		AuditKeep:   cfg.Auth.AuditKeepOrDefault(),
	}, log)
}

// runUser runs "gateway user ...". It works whatever auth.mode is, so the
// first administrator can be created before mode local is switched on.
func runUser(configPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, userUsage)
		return errors.New("no user command")
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	db, err := store.Open(ctx, cfg.Database.Driver, cfg.Database.DSN, quiet)
	if err != nil {
		return err
	}
	defer db.Close()
	svc, err := newAuth(cfg, db, quiet)
	if err != nil {
		return err
	}
	return userCommand(ctx, svc, args, stdin, stdout, stderr)
}

func userCommand(ctx context.Context, svc *auth.Service, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet("user "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	role := fs.String("role", string(auth.RoleObserver), "role of the new user")
	// Flags may come before or after the positional arguments.
	var pos []string
	for {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	need := func(n int) error {
		if len(pos) != n {
			fmt.Fprint(stderr, userUsage)
			return fmt.Errorf("user %s: wrong number of arguments", cmd)
		}
		return nil
	}
	audit := func(action, target string, err error, detail string) {
		res := auth.ResultSuccess
		if err != nil {
			res = auth.ResultFailure
		}
		svc.Audit(ctx, cliActor, action, target, res, "local", detail)
	}

	switch cmd {
	case "add":
		if err := need(1); err != nil {
			return err
		}
		pw, err := readPassword(stdin, stderr)
		if err != nil {
			return err
		}
		u, err := svc.CreateUser(ctx, pos[0], auth.Role(*role), pw)
		audit(auth.ActionUserCreate, strings.ToLower(pos[0]), err, *role)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "user %s created with role %s\n", u.Name, u.Role)
	case "list":
		if err := need(0); err != nil {
			return err
		}
		list, err := svc.ListUsers(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tROLE\tSTATE\tLAST LOGIN")
		for _, u := range list {
			state, last := "enabled", "never"
			if u.Disabled {
				state = "disabled"
			}
			if u.LastLoginAt != nil {
				last = u.LastLoginAt.Local().Format(time.DateTime)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Name, u.Role, state, last)
		}
		return tw.Flush()
	case "passwd":
		if err := need(1); err != nil {
			return err
		}
		pw, err := readPassword(stdin, stderr)
		if err != nil {
			return err
		}
		err = svc.ResetPassword(ctx, pos[0], pw)
		audit(auth.ActionUserPassword, strings.ToLower(pos[0]), err, "")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "password of %s changed; their sessions ended\n", strings.ToLower(pos[0]))
	case "role":
		if err := need(2); err != nil {
			return err
		}
		u, err := svc.SetRole(ctx, pos[0], auth.Role(pos[1]))
		audit(auth.ActionUserRole, strings.ToLower(pos[0]), err, pos[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s is now %s\n", u.Name, u.Role)
	case "disable", "enable":
		if err := need(1); err != nil {
			return err
		}
		action := auth.ActionUserEnable
		if cmd == "disable" {
			action = auth.ActionUserDisable
		}
		u, err := svc.SetDisabled(ctx, pos[0], cmd == "disable")
		audit(action, strings.ToLower(pos[0]), err, "")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s %sd\n", u.Name, cmd)
	case "delete":
		if err := need(1); err != nil {
			return err
		}
		err := svc.DeleteUser(ctx, nil, pos[0])
		audit(auth.ActionUserDelete, strings.ToLower(pos[0]), err, "")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s deleted\n", strings.ToLower(pos[0]))
	default:
		fmt.Fprint(stderr, userUsage)
		return fmt.Errorf("unknown user command %q", cmd)
	}
	return nil
}

// readPassword reads a new password: twice without echo from a terminal,
// or the first line of stdin otherwise.
func readPassword(stdin io.Reader, stderr io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, "Password: ")
		a, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		fmt.Fprint(stderr, "Repeat password: ")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		if string(a) != string(b) {
			return "", errors.New("the passwords do not match")
		}
		return string(a), nil
	}
	line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("no password on stdin")
	}
	return line, nil
}
