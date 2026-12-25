package state

import (
	"encoding/json"
	"strings"
)

func (l *Linter) checkPnCCall(lineNo int, action string, payload json.RawMessage) {
	switch action {
	case "SignCertificate":
		var p struct {
			CSR string `json:"csr"`
		}
		if json.Unmarshal(payload, &p) != nil {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_CSR", "SignCertificate payload is not valid JSON")
			return
		}
		if strings.Contains(p.CSR, "PRIVATE KEY") {
			l.addDiag(lineNo, "error", "ERR_PNC_PRIVATE_KEY_LEAK", "SignCertificate csr must not contain a private key")
			return
		}
		if strings.TrimSpace(p.CSR) == "" {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_CSR", "SignCertificate csr must not be empty")
			return
		}
		if !strings.Contains(p.CSR, "-----BEGIN CERTIFICATE REQUEST-----") {
			l.addDiag(lineNo, "warn", "ERR_PNC_INVALID_CSR", "SignCertificate csr should be a PEM CERTIFICATE REQUEST")
		}
	case "CertificateSigned":
		var p struct {
			CertificateChain string `json:"certificateChain"`
		}
		if json.Unmarshal(payload, &p) != nil {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_CERT_CHAIN", "CertificateSigned payload is not valid JSON")
			return
		}
		if strings.Contains(p.CertificateChain, "PRIVATE KEY") {
			l.addDiag(lineNo, "error", "ERR_PNC_PRIVATE_KEY_LEAK", "CertificateSigned certificateChain must not contain a private key")
			return
		}
		if strings.TrimSpace(p.CertificateChain) == "" || !strings.Contains(p.CertificateChain, "-----BEGIN CERTIFICATE-----") {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_CERT_CHAIN", "CertificateSigned certificateChain must contain a PEM CERTIFICATE")
			return
		}
		if len(p.CertificateChain) > 10000 {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_CERT_CHAIN", "CertificateSigned certificateChain exceeds 10000-byte OCPP 2.0.1 limit")
		}
	case "InstallCertificate":
		var p struct {
			CertificateType string `json:"certificateType"`
			Certificate     string `json:"certificate"`
		}
		if json.Unmarshal(payload, &p) != nil {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_CERT", "InstallCertificate payload is not valid JSON")
			return
		}
		if strings.Contains(p.Certificate, "PRIVATE KEY") {
			l.addDiag(lineNo, "error", "ERR_PNC_PRIVATE_KEY_LEAK", "InstallCertificate certificate must not contain a private key")
			return
		}
		if strings.TrimSpace(p.CertificateType) == "" || !strings.Contains(p.Certificate, "-----BEGIN CERTIFICATE-----") {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_CERT", "InstallCertificate requires certificateType and PEM CERTIFICATE")
		}
	case "Get15118EVCertificate":
		var p struct {
			ISO15118SchemaVersion string `json:"iso15118SchemaVersion"`
			Action                string `json:"action"`
			EXIRequest            string `json:"exiRequest"`
		}
		if json.Unmarshal(payload, &p) != nil {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_EXI_REQ", "Get15118EVCertificate payload is not valid JSON")
			return
		}
		if strings.TrimSpace(p.ISO15118SchemaVersion) == "" || (p.Action != "Install" && p.Action != "Update") || strings.TrimSpace(p.EXIRequest) == "" {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_EXI_REQ", "Get15118EVCertificate requires iso15118SchemaVersion, action (Install|Update), and exiRequest")
		}
	case "GetCertificateStatus":
		var p struct {
			OCSPRequestData *struct {
				HashAlgorithm  string `json:"hashAlgorithm"`
				IssuerNameHash string `json:"issuerNameHash"`
				IssuerKeyHash  string `json:"issuerKeyHash"`
				SerialNumber   string `json:"serialNumber"`
				ResponderURL   string `json:"responderURL"`
			} `json:"ocspRequestData"`
		}
		if json.Unmarshal(payload, &p) != nil || p.OCSPRequestData == nil {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_OCSP_REQ", "GetCertificateStatus requires ocspRequestData object")
			return
		}
		d := p.OCSPRequestData
		if strings.TrimSpace(d.HashAlgorithm) == "" ||
			strings.TrimSpace(d.IssuerNameHash) == "" ||
			strings.TrimSpace(d.IssuerKeyHash) == "" ||
			strings.TrimSpace(d.SerialNumber) == "" ||
			strings.TrimSpace(d.ResponderURL) == "" {
			l.addDiag(lineNo, "error", "ERR_PNC_INVALID_OCSP_REQ", "GetCertificateStatus ocspRequestData missing required hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber, or responderURL")
		}
	}
}
