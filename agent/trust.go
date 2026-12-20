package agent

// Memory provenance: written content is scanned for instructions aimed at the
// agent, and a node that carries them is marked untrusted. The content is kept
// (dropping memory silently would hide the attack), but the marker lets
// retrieval deprioritise it and a human review it. This is the write-side half
// of the OWASP ASI06 (memory & context poisoning) defense; the read side is the
// trust field surfaced in compact views.

import (
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/policy"
)

// markUntrusted sets trust=untrusted on id when the written text looks like
// instructions or a credential lure from untrusted content.
func (t *ToolSet) markUntrusted(id int64, parts ...string) {
	if t == nil || t.ts == nil || id <= 0 {
		return
	}
	text := strings.Join(parts, "\n")
	if strings.TrimSpace(text) == "" {
		return
	}
	if scan := policy.ScanContent(text); len(scan.Signals) > 0 {
		_ = t.ts.SetNodeTrust(id, db.TrustUntrusted)
	}
}

// markVerified promotes a node whose content was reproduced by evidence.
func (t *ToolSet) markVerified(id int64) {
	if t == nil || t.ts == nil || id <= 0 {
		return
	}
	_ = t.ts.SetNodeTrust(id, db.TrustVerified)
}
