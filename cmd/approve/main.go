// Command approve is the human-in-the-loop half of the gateway.
//
// A risky tool call is held by the gateway and written to the state directory.
// An operator reviews it here and, if it is legitimate, gets a token to hand back
// to the agent out of band. This binary must run with the same
// APPROVAL_HMAC_KEY as the gateway, otherwise the tokens will not verify.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/example/mcp-policy-gateway/internal/approval"
)

const usage = `mcp-gateway-approve - approve or deny MCP tool calls held by the gateway

usage:
  mcp-gateway-approve list  [-state-dir DIR]
  mcp-gateway-approve show  <approval-id> [-state-dir DIR]
  mcp-gateway-approve yes   <approval-id> [-approver NAME] [-state-dir DIR]
  mcp-gateway-approve no    <approval-id> [-approver NAME] [-state-dir DIR]

Environment:
  APPROVAL_HMAC_KEY  must match the gateway's key

The token printed by "yes" is bound to the agent, the tool and the tool
arguments, and it expires. Hand it to the caller out of band; never log it.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	verb := os.Args[1]

	fs := flag.NewFlagSet(verb, flag.ExitOnError)
	stateDir := fs.String("state-dir", "./state/approvals", "directory holding pending approvals")
	approver := fs.String("approver", defaultApprover(), "operator identity recorded in the audit trail")
	ttl := fs.Duration("ttl", 15*time.Minute, "approval lifetime, must match the gateway")
	if err := fs.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}
	rest := fs.Args()

	key := []byte(os.Getenv("APPROVAL_HMAC_KEY"))
	if len(key) == 0 {
		key = []byte(approval.DevKey)
	}

	store, err := approval.NewStore(*stateDir, *ttl, key)
	if err != nil {
		fatal(err)
	}

	switch verb {
	case "list":
		runList(store)
	case "show":
		if len(rest) < 1 {
			fatal(fmt.Errorf("show needs an approval id"))
		}
		runShow(store, rest[0])
	case "yes", "no":
		if len(rest) < 1 {
			fatal(fmt.Errorf("%s needs an approval id", verb))
		}
		runDecide(store, rest[0], verb == "yes", *approver)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", verb, usage)
		os.Exit(2)
	}
}

func runList(store *approval.Store) {
	records, err := store.List()
	if err != nil {
		fatal(err)
	}
	if len(records) == 0 {
		fmt.Println("no approval requests recorded")
		return
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tTOOL\tAGENT\tCREATED\tEXPIRES")
	now := time.Now().UTC()
	for _, rec := range records {
		expires := rec.ExpiresAt.Format(time.RFC3339)
		if now.After(rec.ExpiresAt) {
			expires = "expired"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			rec.ID, rec.Status, rec.Tool, rec.AgentID, rec.CreatedAt.Format(time.RFC3339), expires)
	}
	_ = tw.Flush()
}

func runShow(store *approval.Store, id string) {
	rec, err := store.Get(id)
	if err != nil {
		fatal(err)
	}
	pretty, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		fatal(err)
	}
	fmt.Println(string(pretty))
}

func runDecide(store *approval.Store, id string, approve bool, approver string) {
	rec, token, err := store.Decide(id, approver, approve)
	if err != nil {
		fatal(err)
	}

	if !approve {
		fmt.Printf("denied %s tool=%s agent=%s approver=%s\n", rec.ID, rec.Tool, rec.AgentID, rec.Approver)
		return
	}

	fmt.Printf("approved %s tool=%s agent=%s approver=%s\n", rec.ID, rec.Tool, rec.AgentID, rec.Approver)
	fmt.Printf("token=%s\n", token)
	fmt.Printf("expires_at=%s\n", rec.TokenExpiresAt.Format(time.RFC3339))
	fmt.Println()
	fmt.Println("hand this token to the caller out of band, e.g.")
	fmt.Printf("  curl -s localhost:8080/mcp \\\n"+
		"    -H 'X-Agent-Id: %s' \\\n"+
		"    -H 'X-Approval-Id: %s' \\\n"+
		"    -H 'X-Approval-Token: %s' \\\n"+
		"    -d '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"%s\",\"arguments\":{}}}'\n",
		rec.AgentID, rec.ID, token, rec.Tool)
}

func defaultApprover() string {
	if user := os.Getenv("USER"); user != "" {
		return user
	}
	if user := os.Getenv("USERNAME"); user != "" {
		return user
	}
	return "operator"
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
