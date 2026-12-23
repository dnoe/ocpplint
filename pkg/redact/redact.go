// Package redact scrubs PII and credentials from OCPP-J frames and .jsonl traces
// (idTag/idToken/eMAID, serial numbers, ICCID/IMSI, MAC/VIN, Basic/Bearer auth)
// while preserving UniqueId RPC correlation and exact int64 Wh register curves.
package redact

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"
)

var (
	authHeaderRe   = regexp.MustCompile(`(?i)(Authorization\s*:\s*(?:Basic|Bearer)\s+)([^\s"']+)`)
	basicURLRe     = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/"']*:)([^@\s/"']+)(@)`)
	urlQueryCredRe = regexp.MustCompile(`(?i)([?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|X-Goog-Signature|X-Goog-Credential|sig|se|sv|sp|token|access_token|api_key)=)([^&\s"']+)`)
	vinRe          = regexp.MustCompile(`\b[A-HJ-NPR-Z0-9]{17}\b`)
	macRe          = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)

	rawJSONTagKeyRe = regexp.MustCompile(`(?i)("(?:idTag|parentIdTag|idToken|additionalIdToken|customerIdentifier|evccId)"\s*:\s*")((?:\\.|[^"\\])*)(")`)
	rawJSONSecKeyRe = regexp.MustCompile(`(?i)("(?:chargePointSerialNumber|chargeBoxSerialNumber|meterSerialNumber|serialNumber|iccid|imsi|vin|macAddress|mac|emaid|password|authorization|basicAuth|authorizationKey|basicAuthPassword|apnPassword|wifiPassword|wlanPassword|simPin|csr|certificate|certificateChain|exiRequest|exiResponse)"\s*:\s*")((?:\\.|[^"\\])*)(")`)
	rawCfgValRe     = regexp.MustCompile(`(?i)("(?:key|name)"\s*:\s*"([^"]+)"[^}\]]*?"(?:attributeValue|actualValue|value)"\s*:\s*")((?:\\.|[^"\\])*)(")`)
	rawOCMFKeyRe    = regexp.MustCompile(`("(?:ID|GS|MS|GI|UI)"\s*:\s*")((?:\\.|[^"\\])*)(")`)
)

// RedactTrace scrubs PII/secrets across a multi-line .jsonl trace or single OCPP-J frame
// using a fresh random per-call salt so tokens preserve intra-trace correlation without
// exposing unsalted hashes.
func RedactTrace(input []byte) []byte {
	return RedactTraceWithSalt(input, randomSalt())
}

// RedactTraceWithSalt scrubs PII/secrets across a trace using an explicit salt.
func RedactTraceWithSalt(input []byte, salt string) []byte {
	var out bytes.Buffer
	reader := bufio.NewReaderSize(bytes.NewReader(input), 64*1024)
	for {
		chunk, err := reader.ReadBytes('\n')
		if len(chunk) > 0 {
			hadNL := chunk[len(chunk)-1] == '\n'
			line := bytes.TrimSuffix(chunk, []byte("\n"))
			line = bytes.TrimSuffix(line, []byte("\r"))
			redacted := RedactLineWithSalt(line, salt)
			out.Write(redacted)
			if hadNL {
				out.WriteByte('\n')
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
	}
	return out.Bytes()
}

// RedactLine scrubs one OCPP-J frame, {dir, frame} envelope, or raw header line using a random salt.
func RedactLine(line []byte) []byte {
	return RedactLineWithSalt(line, randomSalt())
}

// RedactLineWithSalt scrubs one OCPP-J frame, {dir, frame} envelope, or raw header line using salt.
func RedactLineWithSalt(line []byte, salt string) []byte {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}

	// Scrub raw/prefixed log lines (including embedded JSON payloads) if not pure JSON.
	if trimmed[0] != '[' && trimmed[0] != '{' {
		if idx := bytes.IndexAny(trimmed, "[{"); idx > 0 {
			prefix := scrubRawFallback(string(trimmed[:idx]), salt)
			tail := RedactLineWithSalt(trimmed[idx:], salt)
			return append([]byte(prefix), tail...)
		}
		return []byte(scrubRawFallback(string(trimmed), salt))
	}

	var decoded any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		return []byte(scrubRawFallback(string(trimmed), salt))
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return []byte(scrubRawFallback(string(trimmed), salt))
	}

	scrubValue(decoded, "", salt)
	b, err := marshalNoEscape(decoded)
	if err != nil {
		return []byte(scrubRawFallback(string(trimmed), salt))
	}
	return b
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func scrubRawFallback(s, salt string) string {
	s = scrubInlineURLAndAuth(s)
	s = rawJSONTagKeyRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := rawJSONTagKeyRe.FindStringSubmatch(m)
		if len(parts) != 4 || parts[2] == "" {
			return m
		}
		return parts[1] + maskToken("TAG", parts[2], salt) + parts[3]
	})
	s = rawJSONSecKeyRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := rawJSONSecKeyRe.FindStringSubmatch(m)
		if len(parts) != 4 || parts[2] == "" {
			return m
		}
		return parts[1] + maskToken("SEC", parts[2], salt) + parts[3]
	})
	s = rawCfgValRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := rawCfgValRe.FindStringSubmatch(m)
		if len(parts) != 5 || parts[3] == "" || !isSecretConfigKey(parts[2]) {
			return m
		}
		return parts[1] + maskToken("SEC", parts[3], salt) + parts[4]
	})
	if strings.Contains(s, "OCMF|") || strings.Contains(s, "ocmf|") {
		s = rawOCMFKeyRe.ReplaceAllStringFunc(s, func(m string) string {
			parts := rawOCMFKeyRe.FindStringSubmatch(m)
			if len(parts) != 4 || parts[2] == "" {
				return m
			}
			prefix := "SEC"
			if strings.Contains(parts[1], `"ID"`) {
				prefix = "TAG"
			}
			return parts[1] + maskToken(prefix, parts[2], salt) + parts[3]
		})
	}
	s = macRe.ReplaceAllString(s, "XX:XX:XX:XX:XX:XX")
	s = vinRe.ReplaceAllStringFunc(s, func(m string) string {
		if hasASCIIAlpha(m) {
			return maskToken("VIN", m, salt)
		}
		return m
	})
	return s
}

func scrubInlineURLAndAuth(s string) string {
	s = authHeaderRe.ReplaceAllString(s, `${1}[REDACTED]`)
	s = basicURLRe.ReplaceAllString(s, `${1}[REDACTED]${3}`)
	s = urlQueryCredRe.ReplaceAllString(s, `${1}[REDACTED]`)
	return s
}

func scrubFreeText(s, salt string) string {
	s = scrubInlineURLAndAuth(s)
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s)), "OCMF|") {
		return scrubOCMF(s, salt)
	}
	if macRe.MatchString(s) {
		s = macRe.ReplaceAllString(s, "XX:XX:XX:XX:XX:XX")
	}
	if vinRe.MatchString(s) {
		s = vinRe.ReplaceAllStringFunc(s, func(m string) string {
			if hasASCIIAlpha(m) {
				return maskToken("VIN", m, salt)
			}
			return m
		})
	}
	return s
}

func scrubOCMF(s, salt string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 5 || !strings.EqualFold(trimmed[:5], "OCMF|") {
		return s
	}
	rest := trimmed[5:]
	lastPipe := strings.LastIndexByte(rest, '|')
	payloadStr := rest
	sigSuffix := ""
	if lastPipe >= 0 {
		payloadStr = rest[:lastPipe]
		sigSuffix = rest[lastPipe:]
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(payloadStr))
	dec.UseNumber()
	if err := dec.Decode(&obj); err == nil && obj != nil {
		if id, ok := obj["ID"].(string); ok && id != "" {
			obj["ID"] = maskToken("TAG", id, salt)
		}
		if gi, ok := obj["GI"].(string); ok && gi != "" {
			obj["GI"] = maskToken("SEC", gi, salt)
		}
		if ui, ok := obj["UI"].(string); ok && ui != "" {
			obj["UI"] = maskToken("SEC", ui, salt)
		}
		if gs, ok := obj["GS"].(string); ok && gs != "" {
			obj["GS"] = maskToken("SEC", gs, salt)
		}
		if ms, ok := obj["MS"].(string); ok && ms != "" {
			obj["MS"] = maskToken("SEC", ms, salt)
		}
		if b, merr := marshalNoEscape(obj); merr == nil {
			return "OCMF|" + string(b) + sigSuffix
		}
	}
	scrubbed := rawOCMFKeyRe.ReplaceAllStringFunc(payloadStr, func(m string) string {
		parts := rawOCMFKeyRe.FindStringSubmatch(m)
		if len(parts) != 4 || parts[2] == "" {
			return m
		}
		prefix := "SEC"
		if strings.Contains(parts[1], `"ID"`) {
			prefix = "TAG"
		}
		return parts[1] + maskToken(prefix, parts[2], salt) + parts[3]
	})
	return "OCMF|" + scrubbed + sigSuffix
}

func scrubValue(v any, parentKey, salt string) {
	switch val := v.(type) {
	case []any:
		// Detect NotifyCustomerInformationRequest by checking parent action if needed; otherwise scrub elements.
		isNotifyCust := false
		for i, elem := range val {
			if i == 2 {
				if act, ok := elem.(string); ok && act == "NotifyCustomerInformation" {
					isNotifyCust = true
				}
			}
			if s, ok := elem.(string); ok {
				val[i] = scrubFreeText(s, salt)
				continue
			}
			if isNotifyCust && i == 3 {
				if pm, ok := elem.(map[string]any); ok {
					if ds, ok := pm["data"].(string); ok && ds != "" {
						pm["data"] = maskToken("PII", ds, salt)
					}
				}
			}
			scrubValue(elem, parentKey, salt)
		}
	case map[string]any:
		skipValueScrub := false
		if keyName, ok := val["key"].(string); ok && isSecretConfigKey(keyName) {
			if s, ok := val["value"].(string); ok && s != "" {
				val["value"] = maskToken("SEC", s, salt)
				skipValueScrub = true
			}
		}
		if varObj, ok := val["variable"].(map[string]any); ok {
			if varName, ok := varObj["name"].(string); ok && isSecretConfigKey(varName) {
				if s, ok := val["attributeValue"].(string); ok && s != "" {
					val["attributeValue"] = maskToken("SEC", s, salt)
				}
				if s, ok := val["actualValue"].(string); ok && s != "" {
					val["actualValue"] = maskToken("SEC", s, salt)
				}
				if s, ok := val["value"].(string); ok && s != "" {
					val["value"] = maskToken("SEC", s, salt)
					skipValueScrub = true
				}
				if attrs, ok := val["variableAttribute"].([]any); ok {
					for _, item := range attrs {
						if am, ok := item.(map[string]any); ok {
							if s, ok := am["value"].(string); ok && s != "" {
								am["value"] = maskToken("SEC", s, salt)
							}
						}
					}
				}
			}
		}
		for k, child := range val {
			kl := strings.ToLower(k)
			switch kl {
			case "idtag", "parentidtag", "idtoken", "additionalidtoken", "customeridentifier", "evccid":
				if s, ok := child.(string); ok && s != "" {
					val[k] = maskToken("TAG", s, salt)
					continue
				}
			case "chargepointserialnumber", "chargeboxserialnumber", "meterserialnumber", "serialnumber",
				"iccid", "imsi", "vin", "macaddress", "mac", "emaid", "password",
				"authorization", "basicauth", "authorizationkey", "basicauthpassword", "apnpassword",
				"wifipassword", "wlanpassword", "simpin", "csr", "certificate", "certificatechain",
				"exirequest", "exiresponse":
				if s, ok := child.(string); ok && s != "" {
					val[k] = maskToken("SEC", s, salt)
					continue
				}
			case "key":
				if parentKey == "vpn" {
					if s, ok := child.(string); ok && s != "" {
						val[k] = maskToken("SEC", s, salt)
						continue
					}
				}
			case "data":
				if s, ok := child.(string); ok && s != "" {
					st := strings.TrimSpace(s)
					if len(st) > 0 && (st[0] == '{' || st[0] == '[') {
						val[k] = string(RedactLineWithSalt([]byte(st), salt))
						continue
					}
					val[k] = scrubFreeText(s, salt)
					continue
				}
			case "signedmeterdata":
				if s, ok := child.(string); ok && s != "" {
					if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s)), "OCMF|") {
						val[k] = scrubOCMF(s, salt)
					} else {
						val[k] = maskToken("SEC", s, salt)
					}
					continue
				}
			}
			// Preserve UniqueId, Action, measurands, and numeric int64 Wh registers untouched.
			if kl == "value" && !skipValueScrub {
				if s, ok := child.(string); ok {
					val[k] = scrubFreeText(s, salt)
					continue
				}
			}
			if s, ok := child.(string); ok {
				if kl == "info" || kl == "techinfo" || kl == "errordescription" || kl == "location" || kl == "remotelocation" {
					val[k] = scrubFreeText(s, salt)
					continue
				}
				val[k] = scrubInlineURLAndAuth(s)
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s)), "OCMF|") {
					val[k] = scrubOCMF(val[k].(string), salt)
				}
				continue
			}
			scrubValue(child, kl, salt)
		}
	}
}

func isSecretConfigKey(name string) bool {
	nl := strings.ToLower(strings.TrimSpace(name))
	switch nl {
	case "authorizationkey", "basicauthpassword", "apnpassword", "password",
		"wifipassword", "wlanpassword", "simpin", "iccid", "imsi", "vin",
		"macaddress", "mac", "serialnumber", "chargepointserialnumber",
		"chargeboxserialnumber", "meterserialnumber":
		return true
	}
	for _, sub := range []string{"secret", "password", "apikey", "api_key", "token", "passphrase"} {
		if strings.Contains(nl, sub) {
			return true
		}
	}
	return false
}

func hasASCIIAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

func randomSalt() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func maskToken(prefix, raw, salt string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(salt))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(raw)))
	sum := h.Sum(nil)
	return prefix + "_" + hex.EncodeToString(sum[:4])
}
