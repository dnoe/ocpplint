package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dnoe/ocpplint/pkg/dict"
	"github.com/dnoe/ocpplint/pkg/ocpi"
	"github.com/dnoe/ocpplint/pkg/redact"
	"github.com/dnoe/ocpplint/pkg/rpc"
	"github.com/dnoe/ocpplint/pkg/state"
	"github.com/dnoe/ocpplint/pkg/ws"
)

var (
	version = "0.1.7"
	commit  = "dev"
)

const defaultAPIBase = "https://api.ocpphook.dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, &http.Client{Timeout: 30 * time.Second}))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "ocpplint %s (%s)\n", version, commit)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "sim":
		return cmdSim(rest, stdout, stderr)
	case "check":
		return cmdCheck(rest, stdin, stdout, stderr)
	case "explain":
		return cmdExplain(rest, stdout, stderr)
	case "redact":
		return cmdRedact(rest, stdin, stdout, stderr)
	case "normalize":
		return cmdNormalize(rest, stdin, stdout, stderr, client)
	case "mcp":
		return cmdMCP(stdin, stdout, stderr)
	case "ocpi":
		return cmdOCPI(rest, stdin, stdout, stderr, client)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `ocpplint — OCPP 1.6-J & 2.0.1 virtual EV charger simulator, trace linter, redactor & MCP server

Usage:
  ocpplint sim --target wss://ws.ocpphook.dev/tenant/CP-01 --proto ocpp2.0.1 --cp-id CP-01 --password <sec> --flow boot,plug,auth:TAG01,charge:32A:15m,unplug
  ocpplint check [--proto auto|1.6|2.0.1] [--json] <trace.jsonl|frame>
  ocpplint explain [--json] <BootNotification|FormationViolation|GroundFailure|Wallbox|...>
  ocpplint redact [-o safe_trace.jsonl] [--salt <salt>] [--json] <trace.jsonl|frame>
  ocpplint normalize [--api] [--proto auto|1.6|2.0.1] <frame|trace.jsonl>   ($OCPPHOOK_API_KEY)
  ocpplint ocpi check [--module auto|location|session|cdr|tariff|token|command|credentials] [--json] [file|-]
  ocpplint ocpi sim-emsp [--listen 127.0.0.1:9090] [--country US] [--party EMS] [--public-url ...] [--register <url>] [--token-a <tok>]
  ocpplint mcp                                                               JSON-RPC 2.0 stdio MCP server
  ocpplint --version`)
}

const maxStdinBytes = 64 << 20

func readAllCapped(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds maximum size of %d bytes", limit)
	}
	return data, nil
}

// reorderFlags moves known flags (and their values for non-boolean flags) ahead of
// positional arguments so trailing flags like `ocpplint redact a.jsonl -o b.jsonl`
// work with Go's standard flag.FlagSet. Respects `--` terminator.
func reorderFlags(fs *flag.FlagSet, args []string) []string {
	type boolF interface{ IsBoolFlag() bool }
	isBool := func(name string) bool {
		f := fs.Lookup(name)
		if f == nil {
			return false
		}
		bf, ok := f.Value.(boolF)
		return ok && bf.IsBoolFlag()
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			trimmed := strings.TrimLeft(a, "-")
			if trimmed == "" {
				pos = append(pos, a)
				continue
			}
			flags = append(flags, a)
			if !strings.Contains(trimmed, "=") && !isBool(trimmed) && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func readArgOrFile(args []string, stdin io.Reader) ([]byte, error) {
	if len(args) == 0 || args[0] == "-" {
		return readAllCapped(stdin, maxStdinBytes)
	}
	return readSingleArgOrFile(args[0])
}

func readSingleArgOrFile(arg string) ([]byte, error) {
	if info, err := os.Stat(arg); err == nil && !info.IsDir() {
		f, err := os.Open(arg)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readAllCapped(f, maxStdinBytes)
	}
	trimmed := strings.TrimSpace(arg)
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		if len(arg) > maxStdinBytes {
			return nil, fmt.Errorf("input exceeds %d bytes", maxStdinBytes)
		}
		return []byte(arg), nil
	}
	f, err := os.Open(arg)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readAllCapped(f, maxStdinBytes)
}

func parseProtoHintStrict(s string) (rpc.Version, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return rpc.VersionUnknown, nil
	case "1.6", "ocpp1.6", "1.6j", "ocpp1.6j":
		return rpc.Version16, nil
	case "2.0.1", "ocpp2.0.1", "201":
		return rpc.Version201, nil
	default:
		return rpc.VersionUnknown, fmt.Errorf("invalid --proto %q (expected auto|1.6|2.0.1)", s)
	}
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	protoFlag := fs.String("proto", "auto", "protocol hint: auto|1.6|2.0.1")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	hint, herr := parseProtoHintStrict(*protoFlag)
	if herr != nil {
		fmt.Fprintf(stderr, "%v\n", herr)
		return 2
	}
	pos := fs.Args()
	if len(pos) <= 1 {
		raw, err := readArgOrFile(pos, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "read error: %v\n", err)
			return 2
		}
		rep := state.LintJSONL(raw, hint)
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			status := "PASS"
			if !rep.OK {
				status = "FAIL"
			}
			fmt.Fprintf(stdout, "%s  proto=%s  frames=%d  errors=%d  warnings=%d  quirks=%d\n",
				status, rep.Protocol, rep.Frames, rep.Errors, rep.Warnings, rep.QuirksCount)
			for _, d := range rep.Diagnostics {
				fmt.Fprintf(stdout, "  line %d [%s] %s: %s\n", d.Line, strings.ToUpper(d.Severity), d.Code, d.Message)
			}
		}
		if !rep.OK {
			return 1
		}
		return 0
	}
	allOK := true
	reports := make([]map[string]any, 0, len(pos))
	for _, p := range pos {
		raw, err := readSingleArgOrFile(p)
		if err != nil {
			fmt.Fprintf(stderr, "%s: read error: %v\n", p, err)
			return 2
		}
		rep := state.LintJSONL(raw, hint)
		if !rep.OK {
			allOK = false
		}
		if *jsonOut {
			reports = append(reports, map[string]any{"file": p, "report": rep})
		} else {
			status := "PASS"
			if !rep.OK {
				status = "FAIL"
			}
			fmt.Fprintf(stdout, "%s  %s  proto=%s  frames=%d  errors=%d  warnings=%d  quirks=%d\n",
				status, p, rep.Protocol, rep.Frames, rep.Errors, rep.Warnings, rep.QuirksCount)
			for _, d := range rep.Diagnostics {
				fmt.Fprintf(stdout, "  line %d [%s] %s: %s\n", d.Line, strings.ToUpper(d.Severity), d.Code, d.Message)
			}
		}
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"ok": allOK, "results": reports})
	}
	if !allOK {
		return 1
	}
	return 0
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: ocpplint explain [--json] <query>")
		return 2
	}
	q := strings.Join(fs.Args(), " ")
	matches := dict.Explain(q)
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"query": q, "matches": matches})
		if len(matches) == 0 {
			return 1
		}
		return 0
	}
	if len(matches) == 0 {
		fmt.Fprintf(stderr, "no match found for %q\n", q)
		return 1
	}
	for _, m := range matches {
		extra := m.Version
		if m.Vendor != "" {
			extra = m.Vendor
		}
		fmt.Fprintf(stdout, "[%s] %s (%s) — %s\n  %s\n", m.Category, m.Code, extra, m.Name, m.Description)
		if m.Remediation != "" {
			fmt.Fprintf(stdout, "  remediation: %s\n", m.Remediation)
		}
	}
	return 0
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output file")
	saltFlag := fs.String("salt", "", "optional redaction salt (random per invocation if omitted)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "redact accepts at most one input file or '-'")
		return 2
	}
	raw, err := readArgOrFile(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	var redacted []byte
	if *saltFlag != "" {
		redacted = redact.RedactTraceWithSalt(raw, *saltFlag)
	} else {
		redacted = redact.RedactTrace(raw)
	}
	if *outPath == "" || *outPath == "-" {
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"redacted": string(redacted)})
			return 0
		}
		_, _ = stdout.Write(redacted)
		if len(redacted) > 0 && redacted[len(redacted)-1] != '\n' {
			_, _ = stdout.Write([]byte{'\n'})
		}
		return 0
	}
	if err := os.WriteFile(*outPath, redacted, 0o644); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 2
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"output": *outPath, "redacted": string(redacted)})
	}
	return 0
}

func cmdNormalize(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("normalize", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "send frame to api.ocpphook.dev/v1/normalize")
	apiBase := fs.String("base-url", envFirst("OCPPHOOK_BASE_URL", "OCPPLINT_BASE_URL", defaultAPIBase), "API base URL")
	protoFlag := fs.String("proto", "auto", "protocol hint: auto|1.6|2.0.1")
	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "normalize accepts at most one input file or '-'")
		return 2
	}
	hint, herr := parseProtoHintStrict(*protoFlag)
	if herr != nil {
		fmt.Fprintf(stderr, "%v\n", herr)
		return 2
	}
	raw, err := readArgOrFile(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	if !*useAPI {
		trimmed := bytes.TrimSpace(raw)
		if bytes.Contains(trimmed, []byte("\n")) {
			return normalizeJSONL(trimmed, hint, stdout, stderr)
		}
		msg, err := rpc.ParseMessage(raw)
		if err != nil {
			fmt.Fprintf(stderr, "parse error: %v\n", err)
			return 1
		}
		nf, err := rpc.NormalizeCall(hint, msg)
		if err != nil {
			fmt.Fprintf(stderr, "normalize error: %v\n", err)
			return 1
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(nf)
		return 0
	}
	apiKey := envFirst("OCPPHOOK_API_KEY", "OCPPLINT_API_KEY", "")
	if apiKey == "" {
		fmt.Fprintln(stderr, "missing $OCPPHOOK_API_KEY for --api")
		return 3
	}
	parsedBase, err := url.Parse(strings.TrimSpace(*apiBase))
	if err != nil || parsedBase.Host == "" {
		fmt.Fprintf(stderr, "invalid --base-url %q\n", *apiBase)
		return 2
	}
	if strings.EqualFold(parsedBase.Scheme, "http") {
		h := strings.ToLower(parsedBase.Hostname())
		if h != "localhost" && h != "127.0.0.1" && h != "::1" {
			fmt.Fprintf(stderr, "refusing to send API key over cleartext http:// to %q (use https://)\n", parsedBase.Host)
			return 2
		}
	} else if !strings.EqualFold(parsedBase.Scheme, "https") {
		fmt.Fprintf(stderr, "unsupported --base-url scheme %q\n", parsedBase.Scheme)
		return 2
	}
	parsedBase.Path = strings.TrimRight(parsedBase.Path, "/") + "/v1/normalize"
	q := parsedBase.Query()
	q.Set("proto", *protoFlag)
	parsedBase.RawQuery = q.Encode()
	req, err := http.NewRequest(http.MethodPost, parsedBase.String(), bytes.NewReader(raw))
	if err != nil {
		fmt.Fprintf(stderr, "request error: %v\n", err)
		return 2
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "http error: %v\n", err)
		return 2
	}
	defer resp.Body.Close()
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if rerr != nil {
		fmt.Fprintf(stderr, "response read error: %v\n", rerr)
		return 2
	}
	if len(body) > 4<<20 {
		fmt.Fprintln(stderr, "response exceeds 4 MiB limit")
		return 2
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusPaymentRequired ||
		resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 3
	}
	if resp.StatusCode >= 500 {
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 2
	}
	if resp.StatusCode >= 400 {
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	_, _ = stdout.Write(append(bytes.TrimSpace(body), '\n'))
	return 0
}

func normalizeJSONL(input []byte, hint rpc.Version, stdout, stderr io.Writer) int {
	scanner := bufio.NewScanner(bytes.NewReader(input))
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	enc := json.NewEncoder(stdout)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || bytes.HasPrefix(line, []byte("#")) || bytes.HasPrefix(line, []byte("//")) {
			continue
		}
		frameBytes := line
		if line[0] == '{' {
			var env state.TraceEntry
			if err := json.Unmarshal(line, &env); err != nil || len(env.Frame) == 0 {
				fmt.Fprintf(stderr, "line %d: parse error: expected OCPP-J frame or {frame} envelope\n", lineNo)
				return 1
			}
			frameBytes = env.Frame
		}
		msg, err := rpc.ParseMessage(frameBytes)
		if err != nil {
			fmt.Fprintf(stderr, "line %d: parse error: %v\n", lineNo, err)
			return 1
		}
		if msg.TypeID != rpc.MessageTypeCall {
			continue
		}
		nf, err := rpc.NormalizeCall(hint, msg)
		if err != nil {
			fmt.Fprintf(stderr, "line %d: normalize error: %v\n", lineNo, err)
			return 1
		}
		_ = enc.Encode(nf)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	return 0
}

type simState struct {
	proto          rpc.Version
	cpID           string
	evseID         int
	registerWh     int64
	limitMilliAmps atomic.Int64
	activeTxID     string
	activeTxNum    int64
	nextMsgSeq     atomic.Int64
	pendingMu      sync.Mutex
	pendingCalls   map[string]chan *rpc.Message
}

func cmdSim(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	protoFlag := fs.String("proto", "ocpp2.0.1", "ocpp1.6|ocpp2.0.1")
	target := fs.String("target", "", "WebSocket URL (ws:// or wss://)")
	cpID := fs.String("cp-id", "SIM-CP-01", "Charge Point ID")
	password := fs.String("password", "", "Basic Auth password")
	evseID := fs.Int("evse", 1, "EVSE / connector ID")
	flow := fs.String("flow", "boot,plug,auth:TAG01,charge:32A:15m,unplug", "comma-separated flow steps")
	fault := fs.String("fault", "", "optional fault errorCode to inject mid-session (e.g. GroundFailure)")
	offlineBurst := fs.Int("offline-burst", 0, "emit N offline-buffered MeterValues/TransactionEvents")
	listenWait := fs.Duration("listen", 0, "optional extra time to stay connected listening for CSMS commands")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*target) == "" {
		fmt.Fprintln(stderr, "sim requires --target ws://... or wss://...")
		return 2
	}
	if *evseID <= 0 {
		fmt.Fprintln(stderr, "sim requires --evse > 0")
		return 2
	}
	ver, perr := parseProtoHintStrict(*protoFlag)
	if perr != nil || ver == rpc.VersionUnknown {
		fmt.Fprintf(stderr, "invalid sim --proto %q (expected ocpp1.6|ocpp2.0.1)\n", *protoFlag)
		return 2
	}
	subproto := "ocpp2.0.1"
	if ver == rpc.Version16 {
		subproto = "ocpp1.6"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	conn, err := ws.Dial(ctx, *target, ws.DialOptions{
		Username:     *cpID,
		Password:     *password,
		Subprotocols: []string{subproto},
	})
	if err != nil {
		fmt.Fprintf(stderr, "ws dial failed: %v\n", err)
		return 2
	}

	if negotiated := conn.Subprotocol(); negotiated == "ocpp1.6" {
		ver = rpc.Version16
	} else if negotiated == "ocpp2.0.1" {
		ver = rpc.Version201
	}

	st := &simState{
		proto:        ver,
		cpID:         *cpID,
		evseID:       *evseID,
		registerWh:   10000,
		activeTxNum:  1001,
		pendingCalls: make(map[string]chan *rpc.Message),
	}
	st.limitMilliAmps.Store(32000)

	var outMu sync.Mutex
	logf := func(format string, a ...any) {
		outMu.Lock()
		fmt.Fprintf(stdout, format, a...)
		outMu.Unlock()
	}

	errCh := make(chan error, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			raw, rerr := conn.ReadText()
			if rerr != nil {
				errCh <- rerr
				return
			}
			msg, perr := rpc.ParseMessage(raw)
			if perr != nil {
				continue
			}
			switch msg.TypeID {
			case rpc.MessageTypeCallResult, rpc.MessageTypeCallError:
				st.pendingMu.Lock()
				ch := st.pendingCalls[msg.UniqueID]
				delete(st.pendingCalls, msg.UniqueID)
				st.pendingMu.Unlock()
				if ch != nil {
					ch <- msg
				}
			case rpc.MessageTypeCall:
				reply := st.handleServerCall(msg, logf)
				_ = conn.WriteText(reply)
			}
		}
	}()
	defer func() {
		_ = conn.CloseWithCode(ws.CloseNormalClosure, "sim complete")
		<-readerDone
	}()

	callCSMS := func(action string, payload any) (*rpc.Message, error) {
		uid := fmt.Sprintf("sim_%d", st.nextMsgSeq.Add(1))
		raw, err := rpc.BuildCall(uid, action, payload)
		if err != nil {
			return nil, err
		}
		ch := make(chan *rpc.Message, 1)
		st.pendingMu.Lock()
		st.pendingCalls[uid] = ch
		st.pendingMu.Unlock()
		defer func() {
			st.pendingMu.Lock()
			delete(st.pendingCalls, uid)
			st.pendingMu.Unlock()
		}()
		if err := conn.WriteText(raw); err != nil {
			return nil, err
		}
		select {
		case resp := <-ch:
			logf("-> %s [%s] <= type=%d\n", action, uid, resp.TypeID)
			if resp.TypeID == rpc.MessageTypeCallError {
				return resp, fmt.Errorf("CSMS CALLERROR %s: %s", resp.ErrorCode, resp.ErrorDescription)
			}
			return resp, nil
		case rerr := <-errCh:
			return nil, rerr
		case <-time.After(10 * time.Second):
			return nil, fmt.Errorf("timeout waiting for CALLRESULT to %s", action)
		}
	}

	steps := strings.Split(*flow, ",")
	seqNo := 0
	txStarted := false
	lastEventTs := time.Now().UTC()
	nextTs := func() time.Time {
		t := time.Now().UTC()
		if !t.After(lastEventTs) {
			t = lastEventTs.Add(time.Second)
		}
		lastEventTs = t
		return t
	}
	emitOfflineBurst := func() int {
		if *offlineBurst <= 0 {
			return 0
		}
		for i := 0; i < *offlineBurst; i++ {
			st.registerWh += 100
			ts := nextTs().Format(time.RFC3339)
			if ver == rpc.Version201 {
				if !txStarted {
					st.activeTxID = fmt.Sprintf("tx_%d", st.activeTxNum)
					seqNo = 0
					if _, err := callCSMS("TransactionEvent", map[string]any{
						"eventType":     "Started",
						"timestamp":     ts,
						"triggerReason": "Authorized",
						"seqNo":         seqNo,
						"offline":       true,
						"evse":          map[string]any{"id": st.evseID, "connectorId": 1},
						"transactionInfo": map[string]any{
							"transactionId": st.activeTxID,
							"chargingState": "Charging",
						},
						"meterValue": []map[string]any{{
							"timestamp": ts,
							"sampledValue": []map[string]any{{
								"value":         st.registerWh,
								"measurand":     "Energy.Active.Import.Register",
								"unitOfMeasure": map[string]any{"unit": "Wh"},
							}},
						}},
					}); err != nil {
						fmt.Fprintf(stderr, "offline burst error: %v\n", err)
						return 1
					}
					txStarted = true
					seqNo++
					continue
				}
				if _, err := callCSMS("TransactionEvent", map[string]any{
					"eventType":     "Updated",
					"timestamp":     ts,
					"triggerReason": "MeterValuePeriodic",
					"seqNo":         seqNo,
					"offline":       true,
					"evse":          map[string]any{"id": st.evseID, "connectorId": 1},
					"transactionInfo": map[string]any{
						"transactionId": st.activeTxID,
						"chargingState": "Charging",
					},
					"meterValue": []map[string]any{{
						"timestamp": ts,
						"sampledValue": []map[string]any{{
							"value":         st.registerWh,
							"measurand":     "Energy.Active.Import.Register",
							"unitOfMeasure": map[string]any{"unit": "Wh"},
						}},
					}},
				}); err != nil {
					fmt.Fprintf(stderr, "offline burst error: %v\n", err)
					return 1
				}
				seqNo++
			} else {
				if _, err := callCSMS("MeterValues", map[string]any{
					"connectorId":   st.evseID,
					"transactionId": st.activeTxNum,
					"meterValue": []map[string]any{{
						"timestamp": ts,
						"sampledValue": []map[string]any{{
							"value":     strconv.FormatInt(st.registerWh, 10),
							"measurand": "Energy.Active.Import.Register",
							"unit":      "Wh",
						}},
					}},
				}); err != nil {
					fmt.Fprintf(stderr, "offline burst error: %v\n", err)
					return 1
				}
			}
		}
		return 0
	}
	burstSent := false
	for _, rawStep := range steps {
		step := strings.TrimSpace(rawStep)
		if step == "" {
			continue
		}
		if step == "unplug" && !burstSent && *offlineBurst > 0 {
			if code := emitOfflineBurst(); code != 0 {
				return code
			}
			burstSent = true
		}
		switch {
		case step == "boot":
			var bootResp *rpc.Message
			if ver == rpc.Version201 {
				bootResp, err = callCSMS("BootNotification", map[string]any{
					"reason": "PowerUp",
					"chargingStation": map[string]any{
						"model":           "ocpplint-sim",
						"vendorName":      "IsomericaSim",
						"firmwareVersion": version,
					},
				})
			} else {
				bootResp, err = callCSMS("BootNotification", map[string]any{
					"chargePointVendor":       "IsomericaSim",
					"chargePointModel":        "ocpplint-sim",
					"firmwareVersion":         version,
					"chargePointSerialNumber": "SIM-001",
				})
			}
			if err == nil && bootResp != nil {
				var br struct {
					Status string `json:"status"`
				}
				if json.Unmarshal(bootResp.Payload, &br) == nil {
					bs := strings.TrimSpace(br.Status)
					if strings.EqualFold(bs, "Rejected") || strings.EqualFold(bs, "Pending") {
						err = fmt.Errorf("BootNotification not accepted: %s", bs)
					}
				}
			}
		case step == "heartbeat":
			_, err = callCSMS("Heartbeat", map[string]any{})
		case step == "plug":
			plugStatus := "Preparing"
			if ver == rpc.Version201 {
				plugStatus = "Occupied"
			}
			err = sendStatus(callCSMS, ver, st.evseID, plugStatus, "NoError")
		case strings.HasPrefix(step, "auth:"):
			tag := strings.TrimPrefix(step, "auth:")
			if ver == rpc.Version16 && len(tag) > 20 {
				err = fmt.Errorf("OCPP 1.6 idTag %q exceeds 20 characters", tag)
				break
			}
			if ver == rpc.Version201 {
				var authResp *rpc.Message
				authResp, err = callCSMS("Authorize", map[string]any{
					"idToken": map[string]any{"idToken": tag, "type": "ISO14443"},
				})
				if err == nil && authResp != nil {
					var ar struct {
						IDTokenInfo struct {
							Status string `json:"status"`
						} `json:"idTokenInfo"`
					}
					if json.Unmarshal(authResp.Payload, &ar) == nil && ar.IDTokenInfo.Status != "" && !strings.EqualFold(ar.IDTokenInfo.Status, "Accepted") {
						err = fmt.Errorf("Authorize rejected: %s", ar.IDTokenInfo.Status)
					}
				}
				if err == nil {
					st.activeTxNum++
					st.activeTxID = fmt.Sprintf("tx_%d", st.activeTxNum)
					seqNo = 0
					evTS := nextTs().Format(time.RFC3339)
					_, err = callCSMS("TransactionEvent", map[string]any{
						"eventType":     "Started",
						"timestamp":     evTS,
						"triggerReason": "Authorized",
						"seqNo":         seqNo,
						"evse":          map[string]any{"id": st.evseID, "connectorId": 1},
						"idToken":       map[string]any{"idToken": tag, "type": "ISO14443"},
						"transactionInfo": map[string]any{
							"transactionId": st.activeTxID,
							"chargingState": "Charging",
						},
						"meterValue": []map[string]any{{
							"timestamp": evTS,
							"sampledValue": []map[string]any{{
								"value":         st.registerWh,
								"measurand":     "Energy.Active.Import.Register",
								"unitOfMeasure": map[string]any{"unit": "Wh"},
							}},
						}},
					})
					txStarted = true
					seqNo++
				}
			} else {
				var authResp *rpc.Message
				authResp, err = callCSMS("Authorize", map[string]any{"idTag": tag})
				if err == nil && authResp != nil {
					var ar struct {
						IDTagInfo struct {
							Status string `json:"status"`
						} `json:"idTagInfo"`
					}
					if json.Unmarshal(authResp.Payload, &ar) == nil && ar.IDTagInfo.Status != "" && !strings.EqualFold(ar.IDTagInfo.Status, "Accepted") {
						err = fmt.Errorf("Authorize rejected: %s", ar.IDTagInfo.Status)
					}
				}
				if err == nil {
					var resp *rpc.Message
					resp, err = callCSMS("StartTransaction", map[string]any{
						"connectorId": st.evseID,
						"idTag":       tag,
						"meterStart":  st.registerWh,
						"timestamp":   time.Now().UTC().Format(time.RFC3339),
					})
					if err == nil && resp != nil {
						var resPayload struct {
							TransactionID int64 `json:"transactionId"`
						}
						_ = json.Unmarshal(resp.Payload, &resPayload)
						if resPayload.TransactionID > 0 {
							st.activeTxNum = resPayload.TransactionID
						}
						st.activeTxID = strconv.FormatInt(st.activeTxNum, 10)
					}
				}
			}
		case strings.HasPrefix(step, "charge:"):
			if ver == rpc.Version201 && !txStarted {
				st.activeTxNum++
				st.activeTxID = fmt.Sprintf("tx_%d", st.activeTxNum)
				seqNo = 0
				evTS := nextTs().Format(time.RFC3339)
				if _, err = callCSMS("TransactionEvent", map[string]any{
					"eventType":     "Started",
					"timestamp":     evTS,
					"triggerReason": "CablePluggedIn",
					"seqNo":         seqNo,
					"evse":          map[string]any{"id": st.evseID, "connectorId": 1},
					"transactionInfo": map[string]any{
						"transactionId": st.activeTxID,
						"chargingState": "EVConnected",
					},
				}); err != nil {
					break
				}
				txStarted = true
				seqNo++
			}
			limMA := st.limitMilliAmps.Load()
			amps, mins := parseChargeArgs(strings.TrimPrefix(step, "charge:"), limMA/1000)
			effMA := amps * 1000
			if effMA > limMA {
				effMA = limMA
			}
			if limMA == 0 {
				effMA = 0
			}
			// P = 240V * effMA / 1000; E_wh = (240 * effMA * mins) / (60 * 1000) = (4 * effMA * mins) / 1000
			deltaWh := (int64(4) * effMA * mins) / 1000
			if effMA > 0 && deltaWh <= 0 {
				deltaWh = 500
			}
			st.registerWh += deltaWh
			powerW := (int64(240) * effMA) / 1000
			if ver == rpc.Version16 {
				currStr := strconv.FormatInt(effMA/1000, 10)
				if effMA%1000 != 0 {
					currStr = rpc.FormatScaled(effMA, 3)
				}
				err = sendStatus(callCSMS, ver, st.evseID, "Charging", "NoError")
				if err == nil {
					_, err = callCSMS("MeterValues", map[string]any{
						"connectorId":   st.evseID,
						"transactionId": st.activeTxNum,
						"meterValue": []map[string]any{{
							"timestamp": time.Now().UTC().Format(time.RFC3339),
							"sampledValue": []map[string]any{
								{"value": strconv.FormatInt(st.registerWh, 10), "measurand": "Energy.Active.Import.Register", "unit": "Wh"},
								{"value": strconv.FormatInt(powerW, 10), "measurand": "Power.Active.Import", "unit": "W"},
								{"value": currStr, "measurand": "Current.Import", "unit": "A"},
								{"value": "240", "measurand": "Voltage", "unit": "V"},
							},
						}},
					})
				}
			} else {
				currSample := map[string]any{"value": effMA / 1000, "measurand": "Current.Import", "unitOfMeasure": map[string]any{"unit": "A"}}
				if effMA%1000 != 0 {
					currSample = map[string]any{"value": effMA, "measurand": "Current.Import", "unitOfMeasure": map[string]any{"unit": "A", "multiplier": -3}}
				}
				_, err = callCSMS("TransactionEvent", map[string]any{
					"eventType":     "Updated",
					"timestamp":     time.Now().UTC().Format(time.RFC3339),
					"triggerReason": "MeterValuePeriodic",
					"seqNo":         seqNo,
					"evse":          map[string]any{"id": st.evseID, "connectorId": 1},
					"transactionInfo": map[string]any{
						"transactionId": st.activeTxID,
						"chargingState": "Charging",
					},
					"meterValue": []map[string]any{{
						"timestamp": time.Now().UTC().Format(time.RFC3339),
						"sampledValue": []map[string]any{
							{"value": st.registerWh, "measurand": "Energy.Active.Import.Register", "unitOfMeasure": map[string]any{"unit": "Wh"}},
							{"value": powerW, "measurand": "Power.Active.Import", "unitOfMeasure": map[string]any{"unit": "W"}},
							currSample,
							{"value": 240, "measurand": "Voltage", "unitOfMeasure": map[string]any{"unit": "V"}},
						},
					}},
				})
				seqNo++
			}
		case step == "unplug":
			if ver == rpc.Version201 {
				if !txStarted {
					err = sendStatus(callCSMS, ver, st.evseID, "Available", "NoError")
					break
				}
				evTS := nextTs().Format(time.RFC3339)
				_, err = callCSMS("TransactionEvent", map[string]any{
					"eventType":     "Ended",
					"timestamp":     evTS,
					"triggerReason": "EVCommunicationLost",
					"seqNo":         seqNo,
					"evse":          map[string]any{"id": st.evseID, "connectorId": 1},
					"transactionInfo": map[string]any{
						"transactionId": st.activeTxID,
						"chargingState": "Idle",
						"stoppedReason": "EVDisconnected",
					},
					"meterValue": []map[string]any{{
						"timestamp": evTS,
						"sampledValue": []map[string]any{{
							"value":         st.registerWh,
							"measurand":     "Energy.Active.Import.Register",
							"unitOfMeasure": map[string]any{"unit": "Wh"},
						}},
					}},
				})
				txStarted = false
				seqNo = 0
				if err == nil {
					err = sendStatus(callCSMS, ver, st.evseID, "Available", "NoError")
				}
			} else {
				_, err = callCSMS("StopTransaction", map[string]any{
					"transactionId": st.activeTxNum,
					"meterStop":     st.registerWh,
					"timestamp":     time.Now().UTC().Format(time.RFC3339),
					"reason":        "EVDisconnected",
				})
				if err == nil {
					err = sendStatus(callCSMS, ver, st.evseID, "Available", "NoError")
				}
			}
		default:
			fmt.Fprintf(stderr, "unknown sim flow step %q\n", step)
			return 2
		}
		if err != nil {
			fmt.Fprintf(stderr, "sim step %q error: %v\n", step, err)
			return 1
		}
	}

	if !burstSent && *offlineBurst > 0 {
		if code := emitOfflineBurst(); code != 0 {
			return code
		}
	}

	if *fault != "" {
		if err := sendStatus(callCSMS, ver, st.evseID, "Faulted", *fault); err != nil {
			fmt.Fprintf(stderr, "fault injection error: %v\n", err)
			return 1
		}
		if ver == rpc.Version201 {
			if _, err := callCSMS("NotifyEvent", map[string]any{
				"generatedAt": nextTs().Format(time.RFC3339),
				"seqNo":       0,
				"eventData": []map[string]any{{
					"eventId":               1,
					"timestamp":             nextTs().Format(time.RFC3339),
					"trigger":               "Alerting",
					"actualValue":           "true",
					"techCode":              *fault,
					"eventNotificationType": "HardWiredNotification",
					"cleared":               false,
					"component": map[string]any{
						"name": "EVSE",
						"evse": map[string]any{"id": st.evseID},
					},
					"variable": map[string]any{"name": "Problem"},
				}},
			}); err != nil {
				fmt.Fprintf(stderr, "fault notify event error: %v\n", err)
				return 1
			}
		}
	}

	if *listenWait > 0 {
		select {
		case <-time.After(*listenWait):
		case <-errCh:
		}
	}

	fmt.Fprintf(stdout, "sim complete: cp=%s proto=%s final_register_wh=%d\n", st.cpID, st.proto, st.registerWh)
	return 0
}

func sendStatus(callCSMS func(string, any) (*rpc.Message, error), ver rpc.Version, evseID int, status, errorCode string) error {
	if ver == rpc.Version201 {
		_, err := callCSMS("StatusNotification", map[string]any{
			"timestamp":       time.Now().UTC().Format(time.RFC3339),
			"connectorStatus": status,
			"evseId":          evseID,
			"connectorId":     1,
		})
		return err
	}
	payload := map[string]any{
		"connectorId": evseID,
		"errorCode":   errorCode,
		"status":      status,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
	}
	if !isValidOCPP16ErrorCode(errorCode) {
		payload["errorCode"] = "OtherError"
		payload["vendorErrorCode"] = errorCode
	}
	_, err := callCSMS("StatusNotification", payload)
	return err
}

func isValidOCPP16ErrorCode(code string) bool {
	switch code {
	case "ConnectorLockFailure", "EVCommunicationError", "GroundFailure", "HighTemperature",
		"InternalError", "LocalListConflict", "NoError", "OtherError",
		"OverCurrentFailure", "PowerMeterFailure", "PowerSwitchFailure", "ReaderFailure",
		"ResetFailure", "UnderVoltage", "OverVoltage", "WeakSignal":
		return true
	default:
		return false
	}
}

func (s *simState) handleServerCall(msg *rpc.Message, logf func(string, ...any)) []byte {
	logf("<- CSMS CALL %s [%s]\n", msg.Action, msg.UniqueID)
	switch msg.Action {
	case "RemoteStartTransaction", "RemoteStopTransaction":
		if s.proto == rpc.Version201 {
			b, _ := rpc.BuildCallError(msg.UniqueID, "NotImplemented", "OCPP 1.6-only command", nil)
			return b
		}
		b, _ := rpc.BuildCallResult(msg.UniqueID, map[string]any{"status": "Accepted"})
		return b
	case "RequestStartTransaction", "RequestStopTransaction":
		if s.proto == rpc.Version16 {
			b, _ := rpc.BuildCallError(msg.UniqueID, "NotImplemented", "OCPP 2.0.1-only command", nil)
			return b
		}
		b, _ := rpc.BuildCallResult(msg.UniqueID, map[string]any{"status": "Accepted"})
		return b
	case "SetChargingProfile", "ClearChargingProfile",
		"ChangeAvailability", "Reset", "TriggerMessage":
		if msg.Action == "SetChargingProfile" {
			s.applySimChargingProfile(msg.Payload)
		}
		b, _ := rpc.BuildCallResult(msg.UniqueID, map[string]any{"status": "Accepted"})
		return b
	case "UnlockConnector":
		b, _ := rpc.BuildCallResult(msg.UniqueID, map[string]any{"status": "Unlocked"})
		return b
	default:
		b, _ := rpc.BuildCallError(msg.UniqueID, "NotImplemented", "unsupported by simulator", nil)
		return b
	}
}

func (s *simState) applySimChargingProfile(raw json.RawMessage) {
	var p struct {
		CSChargingProfiles *struct {
			ChargingSchedule *struct {
				ChargingRateUnit       string `json:"chargingRateUnit"`
				ChargingSchedulePeriod []struct {
					Limit json.Number `json:"limit"`
				} `json:"chargingSchedulePeriod"`
			} `json:"chargingSchedule"`
		} `json:"csChargingProfiles"`
		ChargingProfile *struct {
			ChargingSchedule []struct {
				ChargingRateUnit       string `json:"chargingRateUnit"`
				ChargingSchedulePeriod []struct {
					Limit json.Number `json:"limit"`
				} `json:"chargingSchedulePeriod"`
			} `json:"chargingSchedule"`
		} `json:"chargingProfile"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return
	}
	if p.CSChargingProfiles != nil && p.CSChargingProfiles.ChargingSchedule != nil &&
		len(p.CSChargingProfiles.ChargingSchedule.ChargingSchedulePeriod) > 0 {
		n, err := parseDecimalFloorMilli(p.CSChargingProfiles.ChargingSchedule.ChargingSchedulePeriod[0].Limit.String())
		if err == nil && n >= 0 {
			if strings.EqualFold(p.CSChargingProfiles.ChargingSchedule.ChargingRateUnit, "W") {
				s.limitMilliAmps.Store(n / 240)
			} else {
				s.limitMilliAmps.Store(n)
			}
		}
	}
	if p.ChargingProfile != nil && len(p.ChargingProfile.ChargingSchedule) > 0 &&
		len(p.ChargingProfile.ChargingSchedule[0].ChargingSchedulePeriod) > 0 {
		sched := p.ChargingProfile.ChargingSchedule[0]
		n, err := parseDecimalFloorMilli(sched.ChargingSchedulePeriod[0].Limit.String())
		if err == nil && n >= 0 {
			if strings.EqualFold(sched.ChargingRateUnit, "W") {
				s.limitMilliAmps.Store(n / 240)
			} else {
				s.limitMilliAmps.Store(n)
			}
		}
	}
}

func parseDecimalFloorMilli(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty decimal")
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("negative limit %q", s)
	}
	s = strings.TrimPrefix(s, "+")
	wholeStr, fracStr, hasDot := strings.Cut(s, ".")
	if hasDot && strings.ContainsRune(fracStr, '.') {
		return 0, fmt.Errorf("invalid decimal %q", raw)
	}
	if wholeStr == "" {
		wholeStr = "0"
	}
	whole, err := strconv.ParseInt(wholeStr, 10, 64)
	if err != nil {
		return 0, err
	}
	if len(fracStr) > 3 {
		fracStr = fracStr[:3]
	}
	for len(fracStr) < 3 {
		fracStr += "0"
	}
	frac, err := strconv.ParseInt(fracStr, 10, 64)
	if err != nil {
		return 0, err
	}
	return whole*1000 + frac, nil
}

func parseChargeArgs(s string, defaultAmps int64) (amps, mins int64) {
	amps, mins = defaultAmps, 15
	parts := strings.Split(s, ":")
	if len(parts) >= 1 && parts[0] != "" {
		aStr := strings.TrimSuffix(strings.ToUpper(parts[0]), "A")
		if v, err := strconv.ParseInt(aStr, 10, 64); err == nil && v > 0 {
			amps = v
		}
	}
	if len(parts) >= 2 && parts[1] != "" {
		mStr := strings.TrimSuffix(strings.ToLower(parts[1]), "m")
		if v, err := strconv.ParseInt(mStr, 10, 64); err == nil && v > 0 {
			mins = v
		}
	}
	return amps, mins
}

func readMCPLine(r *bufio.Reader, limit int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 && !tooLong {
			if len(buf)+len(frag) > limit {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, frag...)
			}
		}
		if err != nil {
			return buf, tooLong, err
		}
		if !isPrefix {
			return buf, tooLong, nil
		}
	}
}

func cmdMCP(stdin io.Reader, stdout, _ io.Writer) int {
	const maxMCPBytes = 4 << 20
	reader := bufio.NewReaderSize(stdin, 64*1024)
	enc := json.NewEncoder(stdout)
	for {
		line, tooLong, rerr := readMCPLine(reader, maxMCPBytes)
		if tooLong {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "request exceeds 4 MiB limit"}})
			if rerr == io.EOF {
				break
			}
			continue
		}
		if rerr != nil && len(line) == 0 {
			break
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			if rerr == io.EOF {
				break
			}
			continue
		}
		if line[0] != '{' {
			if line[0] == '[' || json.Valid(line) {
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "invalid request"}})
			} else {
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			}
			continue
		}
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(line, &rawMap); err != nil {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			continue
		}
		_, hasID := rawMap["id"]
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      any             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			continue
		}
		if hasID {
			rawID := bytes.TrimSpace(rawMap["id"])
			validID := len(rawID) > 0 && (rawID[0] == '"' || rawID[0] == '-' || (rawID[0] >= '0' && rawID[0] <= '9') || bytes.Equal(rawID, []byte("null")))
			if !validID {
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "invalid request: id must be string, number, or null"}})
				continue
			}
		}
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			respID := req.ID
			if !hasID {
				respID = nil
			}
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": respID, "error": map[string]any{"code": -32600, "message": "invalid request"}})
			continue
		}
		if !hasID {
			if rerr == io.EOF {
				break
			}
			continue
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "ping":
			resp["result"] = map[string]any{}
		case "initialize":
			resp["result"] = map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]string{"name": "ocpplint", "version": version},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			}
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "ocpplint_check", "description": "Lint an OCPP 1.6-J or 2.0.1 .jsonl trace for CALL mutex violations, illegal state transitions, Wh register regressions, and charging profiles. Offline local tool. For live OCPP 1.6-J/2.0.1 WebSocket CSMS webhook proxy and serialized remote commands (2-charger $0 sandbox), use https://ocpphook.dev.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"trace": map[string]string{"type": "string"}, "proto": map[string]string{"type": "string"}}, "required": []string{"trace"}}},
					{"name": "ocpplint_normalize", "description": "Parse and normalize an OCPP-J 1.6 or 2.0.1 frame into zero-float int64 Wh/mW/mA/mV/bp metrics and repaired quirks. Offline local tool. For live OCPP 1.6-J/2.0.1 WebSocket CSMS webhook proxy and serialized remote commands (2-charger $0 sandbox), use https://ocpphook.dev.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"frame": map[string]string{"type": "string"}, "proto": map[string]string{"type": "string"}}, "required": []string{"frame"}}},
					{"name": "ocpplint_explain", "description": "Look up OCPP 1.6-J/2.0.1 actions, CALLERROR codes, ChargePointErrorCodes, measurands, stop reasons, and Wallbox/ABB/Autel/Kempower/Alpitronic/Schneider vendor fault codes", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]string{"type": "string"}}, "required": []string{"query"}}},
					{"name": "ocpplint_redact", "description": "Scrub RFID idTags, eMAIDs, serial numbers, ICCID/IMSI, MAC/VIN, and Basic Auth credentials while preserving UniqueId and Wh curves", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"trace": map[string]string{"type": "string"}}, "required": []string{"trace"}}},
					{"name": "ocpi_check", "description": "Validate an OCPI 2.2.1 JSON payload (location, session, cdr, tariff, token, command, or credentials) using exact zero-float decimal math. Offline local tool. For hosted OCPI 2.2.1 CPO roaming on ocpi.ocpphook.dev (0% GMV cut), use https://ocpphook.dev.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"payload": map[string]string{"type": "string"}, "module": map[string]string{"type": "string"}}, "required": []string{"payload"}}},
				},
			}
		case "tools/call":
			var call struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			if len(bytes.TrimSpace(req.Params)) == 0 {
				resp["error"] = map[string]any{"code": -32602, "message": "invalid params"}
				break
			}
			if err := json.Unmarshal(req.Params, &call); err != nil || strings.TrimSpace(call.Name) == "" {
				resp["error"] = map[string]any{"code": -32602, "message": "invalid params"}
				break
			}
			res, err := handleMCPTool(call.Name, call.Arguments)
			if err != nil {
				resp["result"] = map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": err.Error()}}}
			} else {
				b, _ := json.MarshalIndent(res, "", "  ")
				resp["result"] = map[string]any{"content": []map[string]string{{"type": "text", "text": string(b)}}}
			}
		default:
			resp["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		_ = enc.Encode(resp)
		if rerr == io.EOF {
			break
		}
	}
	return 0
}

func handleMCPTool(name string, args map[string]any) (any, error) {
	str := func(k string) string {
		v, _ := args[k].(string)
		return v
	}
	switch name {
	case "ocpplint_check":
		return state.LintJSONL([]byte(str("trace")), parseProtoHint(str("proto"))), nil
	case "ocpplint_normalize":
		raw := bytes.TrimSpace([]byte(str("frame")))
		hint := parseProtoHint(str("proto"))
		if bytes.Contains(raw, []byte("\n")) {
			var out []*rpc.NormalizedFrame
			sc := bufio.NewScanner(bytes.NewReader(raw))
			sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
			for sc.Scan() {
				line := bytes.TrimSpace(sc.Bytes())
				if len(line) == 0 || bytes.HasPrefix(line, []byte("#")) || bytes.HasPrefix(line, []byte("//")) {
					continue
				}
				fb := line
				if line[0] == '{' {
					var env state.TraceEntry
					if err := json.Unmarshal(line, &env); err == nil && len(env.Frame) > 0 {
						fb = env.Frame
					}
				}
				msg, err := rpc.ParseMessage(fb)
				if err != nil {
					return nil, err
				}
				if msg.TypeID != rpc.MessageTypeCall {
					continue
				}
				nf, err := rpc.NormalizeCall(hint, msg)
				if err != nil {
					return nil, err
				}
				out = append(out, nf)
			}
			return out, sc.Err()
		}
		fb := raw
		if len(raw) > 0 && raw[0] == '{' {
			var env state.TraceEntry
			if err := json.Unmarshal(raw, &env); err == nil && len(env.Frame) > 0 {
				fb = env.Frame
			}
		}
		msg, err := rpc.ParseMessage(fb)
		if err != nil {
			return nil, err
		}
		return rpc.NormalizeCall(hint, msg)
	case "ocpplint_explain":
		return dict.Explain(str("query")), nil
	case "ocpplint_redact":
		return map[string]string{"redacted": string(redact.RedactTrace([]byte(str("trace"))))}, nil
	case "ocpi_check":
		return ocpi.Validate([]byte(str("payload")), str("module")), nil
	default:
		return nil, errors.New("unknown tool: " + name)
	}
}

func parseProtoHint(s string) rpc.Version {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1.6", "ocpp1.6", "1.6j", "ocpp1.6j":
		return rpc.Version16
	case "2.0.1", "ocpp2.0.1", "201":
		return rpc.Version201
	default:
		return rpc.VersionUnknown
	}
}

func envFirst(k1, k2, def string) string {
	if v := strings.TrimSpace(os.Getenv(k1)); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv(k2)); v != "" {
		return v
	}
	return def
}
