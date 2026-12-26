package ocpi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuthTokenHeaderRoundTripAndErrors(t *testing.T) {
	hdr := EncodeAuthTokenHeader("secret-tok-123")
	if !strings.HasPrefix(hdr, "Token ") {
		t.Fatalf("expected Token prefix, got %q", hdr)
	}
	got, err := ParseAuthTokenHeader(hdr)
	if err != nil || got != "secret-tok-123" {
		t.Fatalf("got %q err=%v", got, err)
	}
	for _, bad := range []string{"", "Bearer abc", "Token not-base64!!!", "Token   "} {
		if _, err := ParseAuthTokenHeader(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestParseDecimalZeroFloat(t *testing.T) {
	val, scale, err := ParseDecimal("12.345", 4)
	if err != nil || val != 12345 || scale != 3 {
		t.Fatalf("got val=%d scale=%d err=%v", val, scale, err)
	}
	neg, scale, err := ParseDecimal("-0.5", 2)
	if err != nil || neg != -5 || scale != 1 {
		t.Fatalf("got val=%d scale=%d err=%v", neg, scale, err)
	}
	if _, _, err := ParseDecimal("1.12345", 4); err == nil {
		t.Fatal("expected max scale error")
	}
	if _, _, err := ParseDecimal("1e5", 4); err == nil {
		t.Fatal("expected scientific notation rejection")
	}
}

func TestValidateModules(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	loc := Location{
		CountryCode: "US", PartyID: "OCP", ID: "LOC1", Publish: true,
		Address: "100 Main St", City: "Pittsburgh", Country: "USA",
		Coordinates: GeoLocation{Latitude: "40.4406200", Longitude: "-79.9958900"},
		TimeZone:    "America/New_York",
		EVSEs: []EVSE{{
			UID: "CP1", EvseID: "US*OCP*ECP1", Status: "AVAILABLE",
			Connectors:  []Connector{{ID: "1", Standard: "IEC_62196_T2", Format: "CABLE", PowerType: "AC_1_PHASE", MaxVoltage: 240, MaxAmperage: 32, LastUpdated: now}},
			LastUpdated: now,
		}},
		LastUpdated: now,
	}
	locBytes, _ := json.Marshal(loc)
	if rep := Validate(locBytes, "auto"); !rep.OK || rep.Module != "location" {
		t.Fatalf("expected valid location, got %+v", rep)
	}
	loc.Coordinates.Latitude = "999.0"
	locBad, _ := json.Marshal(loc)
	if rep := Validate(locBad, "location"); rep.OK {
		t.Fatal("expected invalid latitude failure")
	}

	sess := Session{
		CountryCode: "US", PartyID: "OCP", ID: "S1", StartDateTime: now,
		KWh: json.Number("12.345"),
		CDRToken: CDRToken{
			CountryCode: "US", PartyID: "EMS", UID: "TAG1", Type: "RFID", ContractID: "US-EMS-C1",
		},
		AuthMethod: "AUTH_REQUEST", LocationID: "LOC1", EvseUID: "CP1", ConnectorID: "1",
		Currency: "USD", Status: "ACTIVE", LastUpdated: now,
	}
	sessBytes, _ := json.Marshal(sess)
	if rep := Validate(sessBytes, "auto"); !rep.OK || rep.Module != "session" {
		t.Fatalf("expected valid session, got %+v", rep)
	}

	end := now.Add(time.Hour)
	cdr := CDR{
		CountryCode: "US", PartyID: "OCP", ID: "CDR1", SessionID: "S1",
		StartDateTime: now, EndDateTime: end,
		CDRToken:    sess.CDRToken,
		AuthMethod:  "AUTH_REQUEST",
		CDRLocation: CDRLocation{ID: "LOC1", Address: "100 Main", City: "PGH", Country: "USA", Coordinates: GeoLocation{Latitude: "40.4406200", Longitude: "-79.9958900"}, EvseUID: "CP1", EvseID: "US*OCP*ECP1", ConnectorID: "1", ConnectorStandard: "IEC_62196_T2", ConnectorFormat: "CABLE", ConnectorPowerType: "AC_1_PHASE"},
		Currency:    "USD",
		ChargingPeriods: []ChargingPeriod{{
			StartDateTime: now,
			Dimensions:    []CDRDimension{{Type: "ENERGY", Volume: json.Number("12.345")}},
		}},
		SignedData: &SignedData{
			EncodingMethod:        "OCMF",
			EncodingMethodVersion: 1,
			SignedValues:          []SignedValue{{Nature: "END", PlainData: `{"FV":"1.0"}`, SignedData: `OCMF|{"FV":"1.0"}|{"SD":"AA"}`}},
		},
		TotalCost:   Price{ExclVAT: json.Number("4.50")},
		TotalEnergy: json.Number("12.345"),
		TotalTime:   json.Number("1.0000"),
		LastUpdated: end,
	}
	cdrBytes, _ := json.Marshal(cdr)
	if rep := Validate(cdrBytes, "auto"); !rep.OK || rep.Module != "cdr" {
		t.Fatalf("expected valid cdr, got %+v", rep)
	}
	cdr.TotalEnergy = json.Number("-1.0")
	cdrBad, _ := json.Marshal(cdr)
	if rep := Validate(cdrBad, "cdr"); rep.OK {
		t.Fatal("expected negative energy failure")
	}

	// Envelope unwrap test.
	envBytes, _ := json.Marshal(map[string]any{"status_code": 1000, "data": json.RawMessage(cdrBytes)})
	if rep := Validate(envBytes, "auto"); !rep.OK || rep.Module != "cdr" {
		t.Fatalf("expected envelope unwrap valid cdr, got %+v", rep)
	}

	tar := Tariff{
		CountryCode: "US", PartyID: "OCP", ID: "T1", Currency: "USD",
		Elements:    []TariffElement{{PriceComponents: []PriceComponent{{Type: "ENERGY", Price: json.Number("0.35"), StepSize: 1}}}},
		LastUpdated: now,
	}
	tarBytes, _ := json.Marshal(tar)
	if rep := Validate(tarBytes, "auto"); !rep.OK || rep.Module != "tariff" {
		t.Fatalf("expected valid tariff, got %+v", rep)
	}

	tok := Token{
		CountryCode: "US", PartyID: "EMS", UID: "TAG1", Type: "RFID", ContractID: "US-EMS-C1",
		Issuer: "Mock", Valid: true, Whitelist: "ALWAYS", LastUpdated: now,
	}
	tokBytes, _ := json.Marshal(tok)
	if rep := Validate(tokBytes, "auto"); !rep.OK || rep.Module != "token" {
		t.Fatalf("expected valid token, got %+v", rep)
	}

	cred := Credentials{
		Token: "tok_a", URL: "https://example.com/versions",
		Roles: []CredentialsRole{{Role: "EMSP", PartyID: "EMS", CountryCode: "US", BusinessDetails: BusinessDetails{Name: "Test"}}},
	}
	credBytes, _ := json.Marshal(cred)
	if rep := Validate(credBytes, "auto"); !rep.OK || rep.Module != "credentials" {
		t.Fatalf("expected valid credentials, got %+v", rep)
	}

	startCmd, _ := json.Marshal(StartSession{ResponseURL: "https://example.com/cb", LocationID: "LOC1", Token: tok})
	if rep := Validate(startCmd, "auto"); !rep.OK || rep.Module != "command" {
		t.Fatalf("expected valid command, got %+v", rep)
	}
}

func TestMockEMSPHandshakeAndPush(t *testing.T) {
	var emspSrv *httptest.Server
	emsp := NewMockEMSP(MockEMSPConfig{
		CountryCode:   "US",
		PartyID:       "EMS",
		AllowedTokens: map[string]bool{"GOOD1": true},
	})
	emspSrv = httptest.NewServer(emsp)
	defer emspSrv.Close()
	emsp.cfg.PublicURL = emspSrv.URL

	// Fake minimal CPO server.
	var cpoSrv *httptest.Server
	tokenA := "tok_a_init"
	tokenC := "tok_c_active"
	var sawTokenB string
	cpoMux := http.NewServeMux()
	cpoMux.HandleFunc("/versions", func(w http.ResponseWriter, r *http.Request) {
		tok, err := ParseAuthTokenHeader(r.Header.Get("Authorization"))
		if err != nil || tok != tokenA {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "unauthorized", nil)
			return
		}
		writeEnvelope(w, http.StatusOK, 1000, "Success", []VersionInfo{{Version: "2.2.1", URL: cpoSrv.URL + "/2.2.1/details"}})
	})
	cpoMux.HandleFunc("/2.2.1/details", func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(w, http.StatusOK, 1000, "Success", VersionDetails{
			Version: "2.2.1",
			Endpoints: []Endpoint{
				{Identifier: "credentials", Role: "RECEIVER", URL: cpoSrv.URL + "/2.2.1/credentials"},
				{Identifier: "commands", Role: "RECEIVER", URL: cpoSrv.URL + "/2.2.1/cpo/commands"},
			},
		})
	})
	cpoMux.HandleFunc("/2.2.1/credentials", func(w http.ResponseWriter, r *http.Request) {
		var req Credentials
		_ = json.NewDecoder(r.Body).Decode(&req)
		sawTokenB = req.Token
		writeEnvelope(w, http.StatusOK, 1000, "Success", Credentials{
			Token: tokenC, URL: cpoSrv.URL + "/versions",
			Roles: []CredentialsRole{{Role: "CPO", PartyID: "OCP", CountryCode: "US", BusinessDetails: BusinessDetails{Name: "CPO"}}},
		})
	})
	cpoMux.HandleFunc("/2.2.1/cpo/commands/START_SESSION", func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(w, http.StatusOK, 1000, "Success", CommandResponse{Result: "ACCEPTED", Timeout: 20})
	})
	cpoSrv = httptest.NewServer(cpoMux)
	defer cpoSrv.Close()

	cred, err := emsp.RegisterWithCPO(context.Background(), cpoSrv.URL+"/versions", tokenA)
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	if cred.Token != tokenC || sawTokenB != emsp.InboundToken() {
		t.Fatalf("unexpected tokens: got=%q sawB=%q", cred.Token, sawTokenB)
	}
	cr, err := emsp.SendCommand(context.Background(), "START_SESSION", map[string]any{"location_id": "LOC1"})
	if err != nil || cr.Result != "ACCEPTED" {
		t.Fatalf("command failed: %+v err=%v", cr, err)
	}

	// Test auth callback to MockEMSP with TOKEN_B.
	req, _ := http.NewRequest(http.MethodPost, emspSrv.URL+"/2.2.1/emsp/tokens/GOOD1/authorize", nil)
	req.Header.Set("Authorization", EncodeAuthTokenHeader(sawTokenB))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("authorize failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	// Test command result callback.
	cbReq, _ := http.NewRequest(http.MethodPost, emspSrv.URL+"/2.2.1/emsp/commands/START_SESSION/1", strings.NewReader(`{"result":"ACCEPTED"}`))
	cbReq.Header.Set("Authorization", EncodeAuthTokenHeader(sawTokenB))
	cbResp, err := http.DefaultClient.Do(cbReq)
	if err != nil || cbResp.StatusCode != 200 {
		t.Fatalf("command result failed: err=%v resp=%v", err, cbResp)
	}
	cbResp.Body.Close()
	if len(emsp.CommandResults()) != 1 || emsp.CommandResults()[0].Result != "ACCEPTED" {
		t.Fatalf("expected 1 ACCEPTED command result, got %+v", emsp.CommandResults())
	}
}
