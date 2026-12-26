package ocpi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Diagnostic describes a single OCPI 2.2.1 conformance finding.
type Diagnostic struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// Report is returned by Validate and module-specific validators.
type Report struct {
	OK          bool         `json:"ok"`
	Module      string       `json:"module"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

var (
	countryCodeRe = regexp.MustCompile(`^[A-Z]{2}$`)
	partyIDRe     = regexp.MustCompile(`^[A-Z0-9]{3}$`)
	currencyRe    = regexp.MustCompile(`^[A-Z]{3}$`)
	geoCoordRe    = regexp.MustCompile(`^-?[0-9]{1,3}\.[0-9]{5,7}$`)
	emi3Re        = regexp.MustCompile(`^[A-Za-z]{2}\*?[A-Za-z0-9]{3}\*?[Ee][A-Za-z0-9*]{1,30}$`)
	country3Re    = regexp.MustCompile(`^[A-Z]{3}$`)
	decimalRe     = regexp.MustCompile(`^(-)?([0-9]+)(?:\.([0-9]+))?$`)

	validEVSEStatuses = map[string]bool{
		"AVAILABLE": true, "BLOCKED": true, "CHARGING": true, "INOPERATIVE": true,
		"OUTOFORDER": true, "PLANNED": true, "REMOVED": true, "RESERVED": true, "UNKNOWN": true,
	}
	validSessionStatuses = map[string]bool{
		"ACTIVE": true, "COMPLETED": true, "INVALID": true, "PENDING": true, "RESERVATION": true,
	}
	validTokenTypes = map[string]bool{
		"AD_HOC_USER": true, "APP_USER": true, "OTHER": true, "RFID": true,
	}
	validWhitelists = map[string]bool{
		"ALWAYS": true, "ALLOWED": true, "ALLOWED_OFFLINE": true, "NEVER": true,
	}
	validPriceTypes = map[string]bool{
		"ENERGY": true, "FLAT": true, "PARKING_TIME": true, "TIME": true,
	}
	validDimTypes = map[string]bool{
		"CURRENT": true, "ENERGY": true, "ENERGY_EXPORT": true, "ENERGY_IMPORT": true,
		"MAX_CURRENT": true, "MIN_CURRENT": true, "MAX_POWER": true, "MIN_POWER": true,
		"PARKING_TIME": true, "POWER": true, "RESERVATION_TIME": true, "STATE_OF_CHARGE": true, "TIME": true,
	}
	validRoles = map[string]bool{
		"CPO": true, "EMSP": true, "HUB": true, "NAP": true, "NSP": true, "OTHER": true, "SCSP": true,
	}
)

// EncodeAuthTokenHeader encodes a raw OCPI token as an §2.1.3 Base64 Authorization header value.
func EncodeAuthTokenHeader(raw string) string {
	return "Token " + base64.StdEncoding.EncodeToString([]byte(raw))
}

// ParseAuthTokenHeader parses and strictly Base64-decodes an OCPI 2.2.1 §2.1.3 Authorization header.
func ParseAuthTokenHeader(header string) (string, error) {
	trimmed := strings.TrimSpace(header)
	const prefix = "Token "
	if len(trimmed) <= len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return "", errors.New("authorization header must use 'Token <base64>' scheme")
	}
	encoded := strings.TrimSpace(trimmed[len(prefix):])
	if encoded == "" {
		return "", errors.New("empty OCPI token value")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("invalid base64 OCPI token (OCPI 2.2.1 §2.1.3): %w", err)
	}
	raw := string(decoded)
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("decoded OCPI token is empty")
	}
	return raw, nil
}

// ParseDecimal parses an exact decimal string into (scaledInt, scale) without floating-point arithmetic.
func ParseDecimal(s string, maxScale int) (int64, int, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, 0, errors.New("empty decimal value")
	}
	m := decimalRe.FindStringSubmatch(trimmed)
	if m == nil {
		return 0, 0, fmt.Errorf("invalid decimal %q", s)
	}
	neg := m[1] == "-"
	intPart := m[2]
	fracPart := m[3]
	scale := len(fracPart)
	if maxScale >= 0 && scale > maxScale {
		return 0, 0, fmt.Errorf("decimal %q exceeds max scale %d", s, maxScale)
	}
	digits := intPart + fracPart
	u, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("decimal overflow %q: %w", s, err)
	}
	const maxPos = uint64(1<<63 - 1)
	if neg {
		if u > maxPos+1 {
			return 0, 0, fmt.Errorf("decimal underflow %q", s)
		}
		if u == maxPos+1 {
			return -1 << 63, scale, nil
		}
		return -int64(u), scale, nil
	}
	if u > maxPos {
		return 0, 0, fmt.Errorf("decimal overflow %q", s)
	}
	return int64(u), scale, nil
}

func parseCoordE7(coord string, minE7, maxE7 int64) error {
	if !geoCoordRe.MatchString(coord) {
		return fmt.Errorf("must match OCPI GeoLocation regex -?[0-9]{1,3}\\.[0-9]{5,7}")
	}
	val, scale, err := ParseDecimal(coord, 7)
	if err != nil {
		return err
	}
	for scale < 7 {
		if val > 9_000_000_000_000 || val < -9_000_000_000_000 {
			return errors.New("coordinate overflow")
		}
		val *= 10
		scale++
	}
	if val < minE7 || val > maxE7 {
		return fmt.Errorf("coordinate %s out of WGS-84 bounds", coord)
	}
	return nil
}

func addDiag(diags *[]Diagnostic, code, field, msg string) {
	*diags = append(*diags, Diagnostic{Code: code, Field: field, Message: msg})
}

func checkParty(diags *[]Diagnostic, cc, pid string) {
	if !countryCodeRe.MatchString(cc) {
		addDiag(diags, "ERR_COUNTRY_CODE", "country_code", fmt.Sprintf("must be 2 uppercase ISO-3166 letters, got %q", cc))
	}
	if !partyIDRe.MatchString(pid) {
		addDiag(diags, "ERR_PARTY_ID", "party_id", fmt.Sprintf("must be 3 uppercase alphanumeric chars, got %q", pid))
	}
}

func checkGeo(diags *[]Diagnostic, prefix string, g GeoLocation) {
	if err := parseCoordE7(g.Latitude, -900_000_000, 900_000_000); err != nil {
		addDiag(diags, "ERR_GEO_LATITUDE", prefix+".latitude", err.Error())
	}
	if err := parseCoordE7(g.Longitude, -1_800_000_000, 1_800_000_000); err != nil {
		addDiag(diags, "ERR_GEO_LONGITUDE", prefix+".longitude", err.Error())
	}
}

func checkTokenHeaderObj(diags *[]Diagnostic, prefix string, tok CDRToken) {
	if !countryCodeRe.MatchString(tok.CountryCode) {
		addDiag(diags, "ERR_TOKEN_COUNTRY", prefix+".country_code", "must be 2 uppercase letters")
	}
	if !partyIDRe.MatchString(tok.PartyID) {
		addDiag(diags, "ERR_TOKEN_PARTY", prefix+".party_id", "must be 3 uppercase alphanumeric chars")
	}
	if strings.TrimSpace(tok.UID) == "" {
		addDiag(diags, "ERR_TOKEN_UID", prefix+".uid", "required")
	}
	if !validTokenTypes[tok.Type] {
		addDiag(diags, "ERR_TOKEN_TYPE", prefix+".type", fmt.Sprintf("invalid token type %q", tok.Type))
	}
	if strings.TrimSpace(tok.ContractID) == "" {
		addDiag(diags, "ERR_TOKEN_CONTRACT", prefix+".contract_id", "required")
	}
}

func checkNonNegDecimal(diags *[]Diagnostic, code, field string, num json.Number, required bool) {
	raw := strings.TrimSpace(num.String())
	if raw == "" {
		if required {
			addDiag(diags, code, field, "required numeric decimal value")
		}
		return
	}
	val, _, err := ParseDecimal(raw, 6)
	if err != nil {
		addDiag(diags, code, field, err.Error())
		return
	}
	if val < 0 {
		addDiag(diags, code, field, fmt.Sprintf("must be >= 0, got %s", raw))
	}
}

func checkSignedData(diags *[]Diagnostic, sd *SignedData) {
	if sd == nil {
		return
	}
	if strings.TrimSpace(sd.EncodingMethod) == "" {
		addDiag(diags, "ERR_SIGNED_ENCODING", "signed_data.encoding_method", "required")
	}
	if len(sd.SignedValues) == 0 {
		addDiag(diags, "ERR_SIGNED_VALUES", "signed_data.signed_values", "at least one signed_value required")
		return
	}
	for i, sv := range sd.SignedValues {
		p := fmt.Sprintf("signed_data.signed_values[%d]", i)
		if strings.TrimSpace(sv.Nature) == "" {
			addDiag(diags, "ERR_SIGNED_NATURE", p+".nature", "required")
		}
		if strings.TrimSpace(sv.PlainData) == "" {
			addDiag(diags, "ERR_SIGNED_PLAIN", p+".plain_data", "required")
		}
		if strings.TrimSpace(sv.SignedData) == "" {
			addDiag(diags, "ERR_SIGNED_DATA", p+".signed_data", "required")
		}
	}
}

func checkURL(diags *[]Diagnostic, code, field, raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		addDiag(diags, code, field, "required URL")
		return
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		addDiag(diags, code, field, "must be a valid http:// or https:// URL")
	}
}

func decodeStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func finalizeReport(mod string, diags []Diagnostic) Report {
	return Report{OK: len(diags) == 0, Module: mod, Diagnostics: diags}
}

// Validate auto-detects or validates an OCPI 2.2.1 JSON payload against the requested module.
func Validate(raw []byte, module string) Report {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return finalizeReport(module, []Diagnostic{{Code: "ERR_EMPTY_JSON", Message: "input is empty"}})
	}
	// Unwrap OCPI Envelope {"status_code":..., "data": {...}} if present.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return finalizeReport(module, []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
	}
	if dataRaw, hasData := top["data"]; hasData {
		if _, hasSC := top["status_code"]; hasSC {
			trimmed = bytes.TrimSpace(dataRaw)
			top = nil
			if err := json.Unmarshal(trimmed, &top); err != nil {
				return finalizeReport(module, []Diagnostic{{Code: "ERR_INVALID_JSON", Field: "data", Message: err.Error()}})
			}
		}
	}
	mod := strings.ToLower(strings.TrimSpace(module))
	if mod == "" || mod == "auto" {
		mod = detectModule(top)
	}
	switch mod {
	case "location":
		var v Location
		if err := decodeStrict(trimmed, &v); err != nil {
			return finalizeReport(mod, []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
		}
		return ValidateLocation(v)
	case "session":
		var v Session
		if err := decodeStrict(trimmed, &v); err != nil {
			return finalizeReport(mod, []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
		}
		return ValidateSession(v)
	case "cdr":
		var v CDR
		if err := decodeStrict(trimmed, &v); err != nil {
			return finalizeReport(mod, []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
		}
		return ValidateCDR(v)
	case "tariff":
		var v Tariff
		if err := decodeStrict(trimmed, &v); err != nil {
			return finalizeReport(mod, []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
		}
		return ValidateTariff(v)
	case "token":
		var v Token
		if err := decodeStrict(trimmed, &v); err != nil {
			return finalizeReport(mod, []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
		}
		return ValidateToken(v)
	case "credentials":
		var v Credentials
		if err := decodeStrict(trimmed, &v); err != nil {
			return finalizeReport(mod, []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
		}
		return ValidateCredentials(v)
	case "command":
		return ValidateCommand(trimmed)
	default:
		return finalizeReport(mod, []Diagnostic{{Code: "ERR_UNKNOWN_MODULE", Message: fmt.Sprintf("unknown or undetectable OCPI module %q (specify --module location|session|cdr|tariff|token|command|credentials)", mod)}})
	}
}

func detectModule(fields map[string]json.RawMessage) string {
	has := func(k string) bool { _, ok := fields[k]; return ok }
	switch {
	case has("cdr_location") || has("total_energy"):
		return "cdr"
	case has("kwh") || (has("auth_method") && has("start_date_time")):
		return "session"
	case has("evses") || has("coordinates"):
		return "location"
	case has("elements"):
		return "tariff"
	case has("roles") && has("token"):
		return "credentials"
	case has("whitelist") || has("issuer"):
		return "token"
	case has("response_url"):
		return "command"
	default:
		return "unknown"
	}
}

// ValidateLocation validates an OCPI 2.2.1 Location object.
func ValidateLocation(loc Location) Report {
	var diags []Diagnostic
	checkParty(&diags, loc.CountryCode, loc.PartyID)
	if strings.TrimSpace(loc.ID) == "" {
		addDiag(&diags, "ERR_LOCATION_ID", "id", "required")
	}
	if strings.TrimSpace(loc.Address) == "" {
		addDiag(&diags, "ERR_ADDRESS", "address", "required")
	}
	if strings.TrimSpace(loc.City) == "" {
		addDiag(&diags, "ERR_CITY", "city", "required")
	}
	if !country3Re.MatchString(loc.Country) {
		addDiag(&diags, "ERR_COUNTRY", "country", fmt.Sprintf("must be 3 uppercase ISO-3166 alpha-3 letters, got %q", loc.Country))
	}
	checkGeo(&diags, "coordinates", loc.Coordinates)
	if strings.TrimSpace(loc.TimeZone) == "" {
		addDiag(&diags, "ERR_TIME_ZONE", "time_zone", "required")
	}
	if loc.LastUpdated.IsZero() {
		addDiag(&diags, "ERR_LAST_UPDATED", "last_updated", "required RFC3339 timestamp")
	}
	for i, evse := range loc.EVSEs {
		ep := fmt.Sprintf("evses[%d]", i)
		if strings.TrimSpace(evse.UID) == "" {
			addDiag(&diags, "ERR_EVSE_UID", ep+".uid", "required")
		}
		if evse.EvseID != "" && !emi3Re.MatchString(evse.EvseID) {
			addDiag(&diags, "ERR_EMI3_EVSE_ID", ep+".evse_id", fmt.Sprintf("invalid EMI3 format %q", evse.EvseID))
		}
		if !validEVSEStatuses[evse.Status] {
			addDiag(&diags, "ERR_EVSE_STATUS", ep+".status", fmt.Sprintf("invalid status %q", evse.Status))
		}
		if len(evse.Connectors) == 0 {
			addDiag(&diags, "ERR_CONNECTORS_EMPTY", ep+".connectors", "at least one connector required")
		}
		for j, conn := range evse.Connectors {
			cp := fmt.Sprintf("%s.connectors[%d]", ep, j)
			if strings.TrimSpace(conn.ID) == "" {
				addDiag(&diags, "ERR_CONNECTOR_ID", cp+".id", "required")
			}
			if strings.TrimSpace(conn.Standard) == "" {
				addDiag(&diags, "ERR_CONNECTOR_STANDARD", cp+".standard", "required")
			}
			if strings.TrimSpace(conn.Format) == "" {
				addDiag(&diags, "ERR_CONNECTOR_FORMAT", cp+".format", "required")
			}
			if strings.TrimSpace(conn.PowerType) == "" {
				addDiag(&diags, "ERR_CONNECTOR_POWER_TYPE", cp+".power_type", "required")
			}
			if conn.MaxVoltage <= 0 {
				addDiag(&diags, "ERR_CONNECTOR_VOLTAGE", cp+".max_voltage", "must be > 0")
			}
			if conn.MaxAmperage <= 0 {
				addDiag(&diags, "ERR_CONNECTOR_AMPERAGE", cp+".max_amperage", "must be > 0")
			}
		}
	}
	return finalizeReport("location", diags)
}

// ValidateSession validates an OCPI 2.2.1 Session object.
func ValidateSession(s Session) Report {
	var diags []Diagnostic
	checkParty(&diags, s.CountryCode, s.PartyID)
	if strings.TrimSpace(s.ID) == "" {
		addDiag(&diags, "ERR_SESSION_ID", "id", "required")
	}
	if s.StartDateTime.IsZero() {
		addDiag(&diags, "ERR_START_TIME", "start_date_time", "required")
	}
	if s.EndDateTime != nil && !s.StartDateTime.IsZero() && s.EndDateTime.Before(s.StartDateTime) {
		addDiag(&diags, "ERR_TIME_ORDER", "end_date_time", "must be >= start_date_time")
	}
	checkNonNegDecimal(&diags, "ERR_KWH", "kwh", s.KWh, true)
	checkTokenHeaderObj(&diags, "cdr_token", s.CDRToken)
	if strings.TrimSpace(s.AuthMethod) == "" {
		addDiag(&diags, "ERR_AUTH_METHOD", "auth_method", "required")
	}
	if strings.TrimSpace(s.LocationID) == "" {
		addDiag(&diags, "ERR_LOCATION_ID", "location_id", "required")
	}
	if strings.TrimSpace(s.EvseUID) == "" {
		addDiag(&diags, "ERR_EVSE_UID", "evse_uid", "required")
	}
	if strings.TrimSpace(s.ConnectorID) == "" {
		addDiag(&diags, "ERR_CONNECTOR_ID", "connector_id", "required")
	}
	if !currencyRe.MatchString(s.Currency) {
		addDiag(&diags, "ERR_CURRENCY", "currency", fmt.Sprintf("must be 3 uppercase ISO-4217 letters, got %q", s.Currency))
	}
	if s.TotalCost != nil {
		checkNonNegDecimal(&diags, "ERR_TOTAL_COST", "total_cost.excl_vat", s.TotalCost.ExclVAT, true)
		if s.TotalCost.InclVAT.String() != "" {
			checkNonNegDecimal(&diags, "ERR_TOTAL_COST", "total_cost.incl_vat", s.TotalCost.InclVAT, false)
		}
	}
	if !validSessionStatuses[s.Status] {
		addDiag(&diags, "ERR_SESSION_STATUS", "status", fmt.Sprintf("invalid status %q", s.Status))
	}
	if s.LastUpdated.IsZero() {
		addDiag(&diags, "ERR_LAST_UPDATED", "last_updated", "required")
	}
	return finalizeReport("session", diags)
}

// ValidateCDR validates an OCPI 2.2.1 Charge Detail Record object.
func ValidateCDR(c CDR) Report {
	var diags []Diagnostic
	checkParty(&diags, c.CountryCode, c.PartyID)
	if strings.TrimSpace(c.ID) == "" {
		addDiag(&diags, "ERR_CDR_ID", "id", "required")
	}
	if c.StartDateTime.IsZero() {
		addDiag(&diags, "ERR_START_TIME", "start_date_time", "required")
	}
	if c.EndDateTime.IsZero() {
		addDiag(&diags, "ERR_END_TIME", "end_date_time", "required")
	} else if !c.StartDateTime.IsZero() && c.EndDateTime.Before(c.StartDateTime) {
		addDiag(&diags, "ERR_TIME_ORDER", "end_date_time", "must be >= start_date_time")
	}
	checkTokenHeaderObj(&diags, "cdr_token", c.CDRToken)
	if strings.TrimSpace(c.AuthMethod) == "" {
		addDiag(&diags, "ERR_AUTH_METHOD", "auth_method", "required")
	}
	if strings.TrimSpace(c.CDRLocation.ID) == "" {
		addDiag(&diags, "ERR_LOCATION_ID", "cdr_location.id", "required")
	}
	if strings.TrimSpace(c.CDRLocation.Address) == "" {
		addDiag(&diags, "ERR_ADDRESS", "cdr_location.address", "required")
	}
	if strings.TrimSpace(c.CDRLocation.City) == "" {
		addDiag(&diags, "ERR_CITY", "cdr_location.city", "required")
	}
	if !country3Re.MatchString(c.CDRLocation.Country) {
		addDiag(&diags, "ERR_COUNTRY", "cdr_location.country", "must be 3 uppercase ISO-3166 alpha-3 letters")
	}
	checkGeo(&diags, "cdr_location.coordinates", c.CDRLocation.Coordinates)
	if strings.TrimSpace(c.CDRLocation.EvseUID) == "" {
		addDiag(&diags, "ERR_EVSE_UID", "cdr_location.evse_uid", "required")
	}
	if c.CDRLocation.EvseID != "" && !emi3Re.MatchString(c.CDRLocation.EvseID) {
		addDiag(&diags, "ERR_EMI3_EVSE_ID", "cdr_location.evse_id", fmt.Sprintf("invalid EMI3 format %q", c.CDRLocation.EvseID))
	}
	if strings.TrimSpace(c.CDRLocation.ConnectorID) == "" {
		addDiag(&diags, "ERR_CONNECTOR_ID", "cdr_location.connector_id", "required")
	}
	if !currencyRe.MatchString(c.Currency) {
		addDiag(&diags, "ERR_CURRENCY", "currency", fmt.Sprintf("must be 3 uppercase ISO-4217 letters, got %q", c.Currency))
	}
	if len(c.ChargingPeriods) == 0 {
		addDiag(&diags, "ERR_CHARGING_PERIODS", "charging_periods", "at least one charging_period required")
	}
	for i, cp := range c.ChargingPeriods {
		pp := fmt.Sprintf("charging_periods[%d]", i)
		if cp.StartDateTime.IsZero() {
			addDiag(&diags, "ERR_PERIOD_START", pp+".start_date_time", "required")
		}
		if len(cp.Dimensions) == 0 {
			addDiag(&diags, "ERR_PERIOD_DIMENSIONS", pp+".dimensions", "at least one dimension required")
		}
		for j, dim := range cp.Dimensions {
			dp := fmt.Sprintf("%s.dimensions[%d]", pp, j)
			if !validDimTypes[dim.Type] {
				addDiag(&diags, "ERR_DIMENSION_TYPE", dp+".type", fmt.Sprintf("invalid dimension type %q", dim.Type))
			}
			checkNonNegDecimal(&diags, "ERR_DIMENSION_VOLUME", dp+".volume", dim.Volume, true)
		}
	}
	checkSignedData(&diags, c.SignedData)
	checkNonNegDecimal(&diags, "ERR_TOTAL_COST", "total_cost.excl_vat", c.TotalCost.ExclVAT, true)
	if c.TotalCost.InclVAT.String() != "" {
		checkNonNegDecimal(&diags, "ERR_TOTAL_COST", "total_cost.incl_vat", c.TotalCost.InclVAT, false)
	}
	checkNonNegDecimal(&diags, "ERR_TOTAL_ENERGY", "total_energy", c.TotalEnergy, true)
	checkNonNegDecimal(&diags, "ERR_TOTAL_TIME", "total_time", c.TotalTime, true)
	if c.LastUpdated.IsZero() {
		addDiag(&diags, "ERR_LAST_UPDATED", "last_updated", "required")
	}
	return finalizeReport("cdr", diags)
}

// ValidateTariff validates an OCPI 2.2.1 Tariff object.
func ValidateTariff(t Tariff) Report {
	var diags []Diagnostic
	checkParty(&diags, t.CountryCode, t.PartyID)
	if strings.TrimSpace(t.ID) == "" {
		addDiag(&diags, "ERR_TARIFF_ID", "id", "required")
	}
	if !currencyRe.MatchString(t.Currency) {
		addDiag(&diags, "ERR_CURRENCY", "currency", fmt.Sprintf("must be 3 uppercase ISO-4217 letters, got %q", t.Currency))
	}
	if len(t.Elements) == 0 {
		addDiag(&diags, "ERR_TARIFF_ELEMENTS", "elements", "at least one tariff element required")
	}
	for i, el := range t.Elements {
		ep := fmt.Sprintf("elements[%d]", i)
		if len(el.PriceComponents) == 0 {
			addDiag(&diags, "ERR_PRICE_COMPONENTS", ep+".price_components", "at least one price_component required")
		}
		for j, pc := range el.PriceComponents {
			pp := fmt.Sprintf("%s.price_components[%d]", ep, j)
			if !validPriceTypes[pc.Type] {
				addDiag(&diags, "ERR_PRICE_COMPONENT_TYPE", pp+".type", fmt.Sprintf("invalid type %q", pc.Type))
			}
			checkNonNegDecimal(&diags, "ERR_PRICE_VALUE", pp+".price", pc.Price, true)
			if pc.VAT.String() != "" {
				checkNonNegDecimal(&diags, "ERR_VAT_VALUE", pp+".vat", pc.VAT, false)
			}
			if pc.StepSize <= 0 {
				addDiag(&diags, "ERR_STEP_SIZE", pp+".step_size", "must be > 0")
			}
		}
	}
	if t.LastUpdated.IsZero() {
		addDiag(&diags, "ERR_LAST_UPDATED", "last_updated", "required")
	}
	return finalizeReport("tariff", diags)
}

// ValidateToken validates an OCPI 2.2.1 Token object.
func ValidateToken(tok Token) Report {
	var diags []Diagnostic
	checkParty(&diags, tok.CountryCode, tok.PartyID)
	if strings.TrimSpace(tok.UID) == "" {
		addDiag(&diags, "ERR_TOKEN_UID", "uid", "required")
	}
	if !validTokenTypes[tok.Type] {
		addDiag(&diags, "ERR_TOKEN_TYPE", "type", fmt.Sprintf("invalid token type %q", tok.Type))
	}
	if strings.TrimSpace(tok.ContractID) == "" {
		addDiag(&diags, "ERR_TOKEN_CONTRACT", "contract_id", "required")
	}
	if strings.TrimSpace(tok.Issuer) == "" {
		addDiag(&diags, "ERR_TOKEN_ISSUER", "issuer", "required")
	}
	if !validWhitelists[tok.Whitelist] {
		addDiag(&diags, "ERR_TOKEN_WHITELIST", "whitelist", fmt.Sprintf("invalid whitelist %q", tok.Whitelist))
	}
	if tok.LastUpdated.IsZero() {
		addDiag(&diags, "ERR_LAST_UPDATED", "last_updated", "required")
	}
	return finalizeReport("token", diags)
}

// ValidateCredentials validates an OCPI 2.2.1 Credentials object.
func ValidateCredentials(cr Credentials) Report {
	var diags []Diagnostic
	if strings.TrimSpace(cr.Token) == "" {
		addDiag(&diags, "ERR_CREDENTIALS_TOKEN", "token", "required")
	}
	checkURL(&diags, "ERR_CREDENTIALS_URL", "url", cr.URL)
	if len(cr.Roles) == 0 {
		addDiag(&diags, "ERR_CREDENTIALS_ROLES", "roles", "at least one role required")
	}
	for i, r := range cr.Roles {
		rp := fmt.Sprintf("roles[%d]", i)
		if !validRoles[r.Role] {
			addDiag(&diags, "ERR_ROLE", rp+".role", fmt.Sprintf("invalid role %q", r.Role))
		}
		if strings.TrimSpace(r.BusinessDetails.Name) == "" {
			addDiag(&diags, "ERR_BUSINESS_NAME", rp+".business_details.name", "required")
		}
		if !countryCodeRe.MatchString(r.CountryCode) {
			addDiag(&diags, "ERR_COUNTRY_CODE", rp+".country_code", "must be 2 uppercase letters")
		}
		if !partyIDRe.MatchString(r.PartyID) {
			addDiag(&diags, "ERR_PARTY_ID", rp+".party_id", "must be 3 uppercase alphanumeric chars")
		}
	}
	return finalizeReport("credentials", diags)
}

// ValidateCommand validates an OCPI 2.2.1 START_SESSION, STOP_SESSION, or UNLOCK_CONNECTOR command payload.
func ValidateCommand(raw []byte) Report {
	var diags []Diagnostic
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return finalizeReport("command", []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
	}
	if _, hasSessionID := top["session_id"]; hasSessionID {
		var stop StopSession
		if err := decodeStrict(raw, &stop); err != nil {
			return finalizeReport("command", []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
		}
		checkURL(&diags, "ERR_RESPONSE_URL", "response_url", stop.ResponseURL)
		if strings.TrimSpace(stop.SessionID) == "" {
			addDiag(&diags, "ERR_SESSION_ID", "session_id", "required")
		}
		return finalizeReport("command", diags)
	}
	if _, hasTok := top["token"]; hasTok {
		var start StartSession
		if err := decodeStrict(raw, &start); err != nil {
			return finalizeReport("command", []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
		}
		checkURL(&diags, "ERR_RESPONSE_URL", "response_url", start.ResponseURL)
		if strings.TrimSpace(start.LocationID) == "" {
			addDiag(&diags, "ERR_LOCATION_ID", "location_id", "required")
		}
		tokRep := ValidateToken(start.Token)
		for _, d := range tokRep.Diagnostics {
			addDiag(&diags, d.Code, "token."+d.Field, d.Message)
		}
		return finalizeReport("command", diags)
	}
	var unlock UnlockConnector
	if err := decodeStrict(raw, &unlock); err != nil {
		return finalizeReport("command", []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}})
	}
	checkURL(&diags, "ERR_RESPONSE_URL", "response_url", unlock.ResponseURL)
	if strings.TrimSpace(unlock.LocationID) == "" {
		addDiag(&diags, "ERR_LOCATION_ID", "location_id", "required")
	}
	if strings.TrimSpace(unlock.EvseUID) == "" {
		addDiag(&diags, "ERR_EVSE_UID", "evse_uid", "required")
	}
	if strings.TrimSpace(unlock.ConnectorID) == "" {
		addDiag(&diags, "ERR_CONNECTOR_ID", "connector_id", "required")
	}
	return finalizeReport("command", diags)
}
