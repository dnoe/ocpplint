package state

import (
	"testing"

	"github.com/dnoe/ocpplint/pkg/rpc"
)

func TestNIT_CRF_ConcurrentCallsAndSameDirResponse(t *testing.T) {
	trace := `{"dir":"cp->csms","frame":[2,"u1","StartTransaction",{"connectorId":1,"idTag":"TAG1","meterStart":1000,"timestamp":"2026-12-10T10:00:00Z"}]}
{"dir":"cp->csms","frame":[2,"u2","Heartbeat",{}]}
{"dir":"csms->cp","frame":[3,"u1",{"transactionId":42,"idTagInfo":{"status":"Accepted"}}]}
{"dir":"csms->cp","frame":[3,"u2",{"currentTime":"2026-12-10T10:00:01Z"}]}
{"dir":"cp->csms","frame":[2,"u3","Authorize",{"idTag":"TAG1"}]}
{"dir":"cp->csms","frame":[3,"u3",{"idTagInfo":{"status":"Accepted"}}]}
`
	rep := LintJSONL([]byte(trace), rpc.Version16)
	var sawConcurrent, sawSameDir, sawUnmatched bool
	for _, d := range rep.Diagnostics {
		switch d.Code {
		case "ERR_CONCURRENT_CALL":
			sawConcurrent = true
		case "ERR_INVALID_DIRECTION":
			sawSameDir = true
		case "WARN_UNMATCHED_RESPONSE":
			sawUnmatched = true
		}
	}
	if !sawConcurrent || !sawSameDir {
		t.Fatalf("expected ERR_CONCURRENT_CALL and ERR_INVALID_DIRECTION, got %+v", rep.Diagnostics)
	}
	if sawUnmatched {
		t.Fatalf("did not expect WARN_UNMATCHED_RESPONSE, got %+v", rep.Diagnostics)
	}
}

func TestNIT_CRF_OfflineReplayChronologicalRegression(t *testing.T) {
	trace := `[2,"1","TransactionEvent",{"eventType":"Updated","timestamp":"2026-12-10T10:10:00Z","triggerReason":"MeterValuePeriodic","seqNo":2,"evse":{"id":1,"connectorId":1},"transactionInfo":{"transactionId":"tx1"},"meterValue":[{"sampledValue":[{"value":5000,"unitOfMeasure":{"unit":"Wh"}}]}]}]
[3,"1",{}]
[2,"2","TransactionEvent",{"eventType":"Updated","offline":true,"timestamp":"2026-12-10T10:05:00Z","triggerReason":"MeterValuePeriodic","seqNo":1,"evse":{"id":1,"connectorId":1},"transactionInfo":{"transactionId":"tx1"},"meterValue":[{"sampledValue":[{"value":6000,"unitOfMeasure":{"unit":"Wh"}}]}]}]
[3,"2",{}]
`
	rep := LintJSONL([]byte(trace), rpc.Version201)
	if rep.OK {
		t.Fatalf("expected chronological offline regression to fail")
	}
	found := false
	for _, d := range rep.Diagnostics {
		if d.Code == "ERR_METER_REGISTER_REGRESSION" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected ERR_METER_REGISTER_REGRESSION, got %+v", rep.Diagnostics)
	}
}
