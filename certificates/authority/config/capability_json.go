package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// checkProfileJSON rejects ambiguous security profiles and database targets
// before the standard decoder can collapse or overwrite their JSON fields.
func checkProfileJSON(input io.Reader) error {
	decoder := json.NewDecoder(input)
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('{') {
		return nil
	}
	restorationSeen := false
	raSeen := false
	authoritySeen := false
	mtcSeen := false
	dbSeen := false
	issuerFields := make(map[string]bool)
	var listener listenerJSON
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := name.(string)
		if !ok {
			return fmt.Errorf("invalid configuration key")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		// Selection fields are validated as a complete issuer plan after this
		// envelope check. Never let duplicate or case aliases collapse here.
		if strings.EqualFold(field, "maxPopulationPrincipals") {
			if field != "maxPopulationPrincipals" || issuerFields[field] {
				return ErrIssuerPlan
			}
			if _, err := populationLimit(value); err != nil {
				return err
			}
			issuerFields[field] = true
		}
		if strings.EqualFold(field, "issuers") || strings.EqualFold(field, "issuerBindings") {
			if (field != "issuers" && field != "issuerBindings") || issuerFields[field] || bytes.Equal(value, []byte("null")) {
				return ErrIssuerPlan
			}
			issuerFields[field] = true
		}
		if strings.EqualFold(field, "restoration") {
			var state string
			if restorationSeen || field != "restoration" || json.Unmarshal(value, &state) != nil || !validRestorationState(state) {
				return fmt.Errorf("invalid or duplicate restoration guard")
			}
			restorationSeen = true
		}
		if strings.EqualFold(field, "raOperations") {
			if raSeen || field != "raOperations" || string(value) == "null" {
				return fmt.Errorf("duplicate or invalid raOperations")
			}
			raSeen = true
		}
		if err := listener.check(field, value); err != nil {
			return err
		}
		if strings.EqualFold(field, "db") {
			if field != "db" || dbSeen {
				return fmt.Errorf("duplicate or noncanonical database configuration")
			}
			dbSeen = true
			if err := checkDBJSON(value); err != nil {
				return err
			}
			continue
		}
		if strings.EqualFold(field, "mtc") {
			if mtcSeen {
				return fmt.Errorf("duplicate MTC configuration")
			}
			mtcSeen = true
			if err := checkMTCJSON(value); err != nil {
				return err
			}
			continue
		}
		if !strings.EqualFold(field, "authority") {
			continue
		}
		if authoritySeen {
			return &capability.Error{Code: capability.InvalidProfileCode,
				Reason: "duplicate authority configuration"}
		}
		authoritySeen = true
		if err := checkAuthorityProfileJSON(value); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return &capability.Error{Code: capability.InvalidProfileCode,
			Reason: "extra JSON after authority configuration"}
	}
	return nil
}

// checkDBJSON keeps the selected storage target unambiguous before the
// standard decoder applies its case-insensitive, last-value-wins matching.
func checkDBJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("invalid database configuration object")
	}
	if token != json.Delim('{') {
		return nil
	}
	known := []string{
		"type", "dataSource", "valueDir", "database", "maxOpenConns",
		"sqlOperationTimeout", "badgerFileLoadingMode",
	}
	seen := make(map[string]bool)
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("invalid database configuration field")
		}
		field, ok := name.(string)
		if !ok {
			return fmt.Errorf("invalid database configuration field")
		}
		folded := strings.ToLower(field)
		if seen[folded] {
			return fmt.Errorf("duplicate database configuration field")
		}
		seen[folded] = true
		for _, canonical := range known {
			if strings.EqualFold(field, canonical) && field != canonical {
				return fmt.Errorf("noncanonical database configuration field")
			}
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return fmt.Errorf("invalid database configuration value")
		}
	}
	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("invalid database configuration object")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("extra JSON after database configuration")
	}
	return nil
}

func checkMTCJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return fmt.Errorf("MTC configuration must be an object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := name.(string)
		if !ok || seen[strings.ToLower(field)] {
			return fmt.Errorf("duplicate or invalid MTC configuration key")
		}
		seen[strings.ToLower(field)] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if strings.EqualFold(field, "lifecycle") {
			if err := checkMTCLifecycleJSON(value); err != nil {
				return err
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	var result MTCConfig
	if err := strict.Decode(&result); err != nil {
		return err
	}
	if _, err := strict.Token(); err != io.EOF {
		return fmt.Errorf("extra JSON after MTC configuration")
	}
	return nil
}

// The strict decoder rejects unknown fields, but encoding/json otherwise
// accepts duplicate keys. Trust-source and store selection must be unambiguous.
func checkMTCLifecycleJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return fmt.Errorf("MTC lifecycle configuration must be an object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := name.(string)
		if !ok || seen[strings.ToLower(field)] {
			return fmt.Errorf("duplicate or invalid MTC lifecycle configuration key")
		}
		seen[strings.ToLower(field)] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if strings.EqualFold(field, "stateStore") || strings.EqualFold(field, "anchorStore") {
			if err := checkDBJSON(value); err != nil {
				return err
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("extra JSON after MTC lifecycle configuration")
	}
	return nil
}

func checkAuthorityProfileJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('{') {
		return nil
	}
	profileSeen := false
	provisionersSeen := false
	exclusiveSeen := false
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := name.(string)
		if !ok {
			return fmt.Errorf("invalid authority configuration key")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if strings.EqualFold(field, "provisioners") {
			if provisionersSeen || field != "provisioners" {
				return fmt.Errorf("duplicate or noncanonical provisioners")
			}
			provisionersSeen = true
		}
		if strings.EqualFold(field, "exclusiveSQLAdmin") {
			if exclusiveSeen || field != "exclusiveSQLAdmin" || (string(value) != "true" && string(value) != "false") {
				return fmt.Errorf("duplicate or invalid exclusiveSQLAdmin")
			}
			exclusiveSeen = true
			continue
		}
		if !strings.EqualFold(field, "x509Profile") {
			continue
		}
		if profileSeen {
			return &capability.Error{Code: capability.InvalidProfileCode,
				Reason: "duplicate X.509 profile"}
		}
		profileSeen = true
		var profile string
		if err := json.Unmarshal(value, &profile); err != nil || profile == "" {
			return &capability.Error{Code: capability.InvalidProfileCode,
				Reason: "X.509 profile must be a non-empty string"}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("invalid authority configuration: %w", err)
	}
	return nil
}
