package server

import "testing"

func TestSyntheticProcessEvent(t *testing.T) {
	ev := syntheticProcessEvent("whoami", "", "alice")
	if ev["CommandLine"] != "whoami" || ev["User"] != "alice" || ev["Image"] != "/bin/bash" {
		t.Fatalf("event = %v", ev)
	}
	if ev["EventID"] != 1 {
		t.Fatalf("EventID = %v, want 1 (Sysmon process creation)", ev["EventID"])
	}
}

func TestMatchSigmaRule(t *testing.T) {
	rule := `title: mimikatz execution
id: 11111111-1111-1111-1111-111111111111
level: high
logsource:
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'mimikatz'
  condition: sel
`
	ok, err := matchSigmaRule(rule, syntheticProcessEvent("mimikatz sekurlsa::logonpasswords", "", "u"))
	if err != nil || !ok {
		t.Fatalf("attack command: ok=%v err=%v", ok, err)
	}
	if ok, err := matchSigmaRule(rule, syntheticProcessEvent("ls -la", "", "u")); err != nil || ok {
		t.Fatalf("benign command: ok=%v err=%v", ok, err)
	}
	if _, err := matchSigmaRule("detection: [not valid", syntheticProcessEvent("x", "", "u")); err == nil {
		t.Fatal("malformed rule should be an error")
	}
}
