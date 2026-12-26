package ocpi

import (
	"encoding/json"
	"time"
)

// Envelope is the standard OCPI 2.2.1 JSON response wrapper.
type Envelope struct {
	Data          json.RawMessage `json:"data,omitempty"`
	StatusCode    int             `json:"status_code"`
	StatusMessage string          `json:"status_message,omitempty"`
	Timestamp     string          `json:"timestamp"`
}

// VersionInfo represents a single entry returned by GET /versions.
type VersionInfo struct {
	Version string `json:"version"`
	URL     string `json:"url"`
}

// Endpoint describes a module endpoint returned by GET /2.2.1/details.
type Endpoint struct {
	Identifier string `json:"identifier"`
	Role       string `json:"role"`
	URL        string `json:"url"`
}

// VersionDetails is returned by GET /2.2.1/details.
type VersionDetails struct {
	Version   string     `json:"version"`
	Endpoints []Endpoint `json:"endpoints"`
}

// BusinessDetails describes an OCPI party's business metadata.
type BusinessDetails struct {
	Name    string `json:"name"`
	Website string `json:"website,omitempty"`
}

// CredentialsRole binds a party identity to an OCPI role.
type CredentialsRole struct {
	Role            string          `json:"role"`
	BusinessDetails BusinessDetails `json:"business_details"`
	PartyID         string          `json:"party_id"`
	CountryCode     string          `json:"country_code"`
}

// Credentials is exchanged during the OCPI 2.2.1 handshake.
type Credentials struct {
	Token string            `json:"token"`
	URL   string            `json:"url"`
	Roles []CredentialsRole `json:"roles"`
}

// GeoLocation carries WGS-84 coordinates as fixed-point decimal strings.
type GeoLocation struct {
	Latitude  string `json:"latitude"`
	Longitude string `json:"longitude"`
}

// Connector describes an OCPI 2.2.1 connector.
type Connector struct {
	ID          string    `json:"id"`
	Standard    string    `json:"standard"`
	Format      string    `json:"format"`
	PowerType   string    `json:"power_type"`
	MaxVoltage  int64     `json:"max_voltage"`
	MaxAmperage int64     `json:"max_amperage"`
	MaxPowerW   int64     `json:"max_electric_power,omitempty"`
	TariffIDs   []string  `json:"tariff_ids,omitempty"`
	LastUpdated time.Time `json:"last_updated"`
}

// EVSE describes an OCPI 2.2.1 Electric Vehicle Supply Equipment unit.
type EVSE struct {
	UID         string      `json:"uid"`
	EvseID      string      `json:"evse_id,omitempty"`
	Status      string      `json:"status"`
	Connectors  []Connector `json:"connectors"`
	LastUpdated time.Time   `json:"last_updated"`
}

// Location describes an OCPI 2.2.1 charging location.
type Location struct {
	CountryCode string      `json:"country_code"`
	PartyID     string      `json:"party_id"`
	ID          string      `json:"id"`
	Publish     bool        `json:"publish"`
	Name        string      `json:"name,omitempty"`
	Address     string      `json:"address"`
	City        string      `json:"city"`
	PostalCode  string      `json:"postal_code,omitempty"`
	Country     string      `json:"country"`
	Coordinates GeoLocation `json:"coordinates"`
	TimeZone    string      `json:"time_zone"`
	EVSEs       []EVSE      `json:"evses,omitempty"`
	LastUpdated time.Time   `json:"last_updated"`
}

// PriceComponent describes one billable component of an OCPI tariff element.
type PriceComponent struct {
	Type     string      `json:"type"`
	Price    json.Number `json:"price"`
	VAT      json.Number `json:"vat,omitempty"`
	StepSize int64       `json:"step_size"`
}

// TariffElement groups price components with optional restrictions.
type TariffElement struct {
	PriceComponents []PriceComponent `json:"price_components"`
	Restrictions    json.RawMessage  `json:"restrictions,omitempty"`
}

// Tariff describes an OCPI 2.2.1 Tariff object.
type Tariff struct {
	CountryCode string          `json:"country_code"`
	PartyID     string          `json:"party_id"`
	ID          string          `json:"id"`
	Currency    string          `json:"currency"`
	Type        string          `json:"type,omitempty"`
	Elements    []TariffElement `json:"elements"`
	LastUpdated time.Time       `json:"last_updated"`
}

// CDRToken identifies the driver token used in a session or CDR.
type CDRToken struct {
	CountryCode string `json:"country_code"`
	PartyID     string `json:"party_id"`
	UID         string `json:"uid"`
	Type        string `json:"type"`
	ContractID  string `json:"contract_id"`
}

// Price holds VAT-exclusive and optional VAT-inclusive monetary totals.
type Price struct {
	ExclVAT json.Number `json:"excl_vat"`
	InclVAT json.Number `json:"incl_vat,omitempty"`
}

// Session describes an OCPI 2.2.1 charging session.
type Session struct {
	CountryCode   string      `json:"country_code"`
	PartyID       string      `json:"party_id"`
	ID            string      `json:"id"`
	StartDateTime time.Time   `json:"start_date_time"`
	EndDateTime   *time.Time  `json:"end_date_time,omitempty"`
	KWh           json.Number `json:"kwh"`
	CDRToken      CDRToken    `json:"cdr_token"`
	AuthMethod    string      `json:"auth_method"`
	LocationID    string      `json:"location_id"`
	EvseUID       string      `json:"evse_uid"`
	ConnectorID   string      `json:"connector_id"`
	Currency      string      `json:"currency"`
	TotalCost     *Price      `json:"total_cost,omitempty"`
	Status        string      `json:"status"`
	LastUpdated   time.Time   `json:"last_updated"`
}

// CDRDimension describes a single ENERGY/TIME/PARKING_TIME dimension.
type CDRDimension struct {
	Type   string      `json:"type"`
	Volume json.Number `json:"volume"`
}

// ChargingPeriod holds a timestamped list of CDR dimensions.
type ChargingPeriod struct {
	StartDateTime time.Time      `json:"start_date_time"`
	Dimensions    []CDRDimension `json:"dimensions"`
}

// SignedValue holds a single Eichrecht/OCMF signed meter reading.
type SignedValue struct {
	Nature     string `json:"nature"`
	PlainData  string `json:"plain_data"`
	SignedData string `json:"signed_data"`
}

// SignedData carries cryptographically signed metering evidence (e.g., OCMF).
type SignedData struct {
	EncodingMethod        string        `json:"encoding_method"`
	EncodingMethodVersion int           `json:"encoding_method_version,omitempty"`
	PublicKey             string        `json:"public_key,omitempty"`
	SignedValues          []SignedValue `json:"signed_values"`
}

// CDRLocation identifies where a CDR session took place.
type CDRLocation struct {
	ID                 string      `json:"id"`
	Name               string      `json:"name,omitempty"`
	Address            string      `json:"address"`
	City               string      `json:"city"`
	PostalCode         string      `json:"postal_code,omitempty"`
	Country            string      `json:"country"`
	Coordinates        GeoLocation `json:"coordinates"`
	EvseUID            string      `json:"evse_uid"`
	EvseID             string      `json:"evse_id"`
	ConnectorID        string      `json:"connector_id"`
	ConnectorStandard  string      `json:"connector_standard"`
	ConnectorFormat    string      `json:"connector_format"`
	ConnectorPowerType string      `json:"connector_power_type"`
}

// CDR describes an OCPI 2.2.1 Charge Detail Record.
type CDR struct {
	CountryCode     string           `json:"country_code"`
	PartyID         string           `json:"party_id"`
	ID              string           `json:"id"`
	SessionID       string           `json:"session_id,omitempty"`
	StartDateTime   time.Time        `json:"start_date_time"`
	EndDateTime     time.Time        `json:"end_date_time"`
	CDRToken        CDRToken         `json:"cdr_token"`
	AuthMethod      string           `json:"auth_method"`
	CDRLocation     CDRLocation      `json:"cdr_location"`
	Currency        string           `json:"currency"`
	ChargingPeriods []ChargingPeriod `json:"charging_periods"`
	SignedData      *SignedData      `json:"signed_data,omitempty"`
	TotalCost       Price            `json:"total_cost"`
	TotalEnergy     json.Number      `json:"total_energy"`
	TotalTime       json.Number      `json:"total_time"`
	LastUpdated     time.Time        `json:"last_updated"`
}

// Token describes an OCPI 2.2.1 driver Token object.
type Token struct {
	CountryCode string    `json:"country_code"`
	PartyID     string    `json:"party_id"`
	UID         string    `json:"uid"`
	Type        string    `json:"type"`
	ContractID  string    `json:"contract_id"`
	Issuer      string    `json:"issuer"`
	Valid       bool      `json:"valid"`
	Whitelist   string    `json:"whitelist"`
	LastUpdated time.Time `json:"last_updated"`
}

// AuthorizationInfo is returned by POST /tokens/{uid}/authorize.
type AuthorizationInfo struct {
	Allowed                string `json:"allowed"`
	Token                  *Token `json:"token,omitempty"`
	AuthorizationReference string `json:"authorization_reference,omitempty"`
}

// StartSession is the OCPI 2.2.1 START_SESSION command payload.
type StartSession struct {
	ResponseURL            string `json:"response_url"`
	Token                  Token  `json:"token"`
	LocationID             string `json:"location_id"`
	EvseUID                string `json:"evse_uid,omitempty"`
	ConnectorID            string `json:"connector_id,omitempty"`
	AuthorizationReference string `json:"authorization_reference,omitempty"`
}

// StopSession is the OCPI 2.2.1 STOP_SESSION command payload.
type StopSession struct {
	ResponseURL string `json:"response_url"`
	SessionID   string `json:"session_id"`
}

// UnlockConnector is the OCPI 2.2.1 UNLOCK_CONNECTOR command payload.
type UnlockConnector struct {
	ResponseURL string `json:"response_url"`
	LocationID  string `json:"location_id"`
	EvseUID     string `json:"evse_uid"`
	ConnectorID string `json:"connector_id"`
}

// CommandResponse is the synchronous response to POST /commands/{cmd}.
type CommandResponse struct {
	Result  string `json:"result"`
	Timeout int    `json:"timeout"`
}

// CommandResult is the asynchronous callback posted to response_url.
type CommandResult struct {
	Result string `json:"result"`
}
