package state

import (
	"os"
	"strings"
	"testing"

	"github.com/dnoe/ocpplint/pkg/rpc"
)

func hasDiagCode(rep *Report, code string) bool {
	for _, d := range rep.Diagnostics {
		if d.Code == code {
			return true
		}
	}
	return false
}

func TestPnCISO15118LintRules(t *testing.T) {
	t.Run("valid_example_trace", func(t *testing.T) {
		raw, err := os.ReadFile("../../examples/pnc_15118_201.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		rep := LintJSONL(raw, rpc.Version201)
		if !rep.OK || rep.Errors != 0 {
			t.Fatalf("expected valid PnC trace, got ok=%v errors=%d diags=%+v", rep.OK, rep.Errors, rep.Diagnostics)
		}
	})

	t.Run("sign_certificate_invalid_and_key_leak", func(t *testing.T) {
		bad := `[2,"s1","SignCertificate",{"csr":"not-a-pem"}]`
		if rep := LintJSONL([]byte(bad), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_INVALID_CSR") {
			t.Fatalf("expected ERR_PNC_INVALID_CSR, got %+v", rep.Diagnostics)
		}
		leak := `[2,"s2","SignCertificate",{"csr":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}]`
		if rep := LintJSONL([]byte(leak), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_PRIVATE_KEY_LEAK") {
			t.Fatalf("expected ERR_PNC_PRIVATE_KEY_LEAK, got %+v", rep.Diagnostics)
		}
	})

	t.Run("certificate_signed_checks", func(t *testing.T) {
		bad := `[2,"c1","CertificateSigned",{"certificateChain":"invalid"}]`
		if rep := LintJSONL([]byte(bad), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_INVALID_CERT_CHAIN") {
			t.Fatalf("expected ERR_PNC_INVALID_CERT_CHAIN, got %+v", rep.Diagnostics)
		}
		leak := `[2,"c2","CertificateSigned",{"certificateChain":"-----BEGIN EC PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----"}]`
		if rep := LintJSONL([]byte(leak), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_PRIVATE_KEY_LEAK") {
			t.Fatalf("expected ERR_PNC_PRIVATE_KEY_LEAK, got %+v", rep.Diagnostics)
		}
		huge := `[2,"c3","CertificateSigned",{"certificateChain":"-----BEGIN CERTIFICATE-----\n` + strings.Repeat("A", 10001) + `\n-----END CERTIFICATE-----"}]`
		if rep := LintJSONL([]byte(huge), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_INVALID_CERT_CHAIN") {
			t.Fatalf("expected ERR_PNC_INVALID_CERT_CHAIN for >10000 bytes, got %+v", rep.Diagnostics)
		}
	})

	t.Run("install_certificate_checks", func(t *testing.T) {
		bad := `[2,"i1","InstallCertificate",{"certificateType":"V2GRootCertificate","certificate":"nope"}]`
		if rep := LintJSONL([]byte(bad), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_INVALID_CERT") {
			t.Fatalf("expected ERR_PNC_INVALID_CERT, got %+v", rep.Diagnostics)
		}
		leak := `[2,"i2","InstallCertificate",{"certificateType":"V2GRootCertificate","certificate":"-----BEGIN PRIVATE KEY-----"}]`
		if rep := LintJSONL([]byte(leak), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_PRIVATE_KEY_LEAK") {
			t.Fatalf("expected ERR_PNC_PRIVATE_KEY_LEAK, got %+v", rep.Diagnostics)
		}
	})

	t.Run("get_15118_ev_cert_and_ocsp", func(t *testing.T) {
		badEV := `[2,"e1","Get15118EVCertificate",{"iso15118SchemaVersion":"urn:iso:15118:2:2013:MsgDef","action":"Delete","exiRequest":""}]`
		if rep := LintJSONL([]byte(badEV), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_INVALID_EXI_REQ") {
			t.Fatalf("expected ERR_PNC_INVALID_EXI_REQ, got %+v", rep.Diagnostics)
		}
		badOCSP := `[2,"o1","GetCertificateStatus",{"ocspRequestData":{"hashAlgorithm":"SHA256","serialNumber":"01"}}]`
		if rep := LintJSONL([]byte(badOCSP), rpc.Version201); !hasDiagCode(rep, "ERR_PNC_INVALID_OCSP_REQ") {
			t.Fatalf("expected ERR_PNC_INVALID_OCSP_REQ, got %+v", rep.Diagnostics)
		}
	})
}
