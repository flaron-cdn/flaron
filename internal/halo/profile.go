package halo

import (
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

const (
	FieldRequirementHidden   = "hidden"
	FieldRequirementOptional = "optional"
	FieldRequirementRequired = "required"

	maxProfileFieldValueLen = 256
	maxProfileLongValueLen  = 512
)

// ProfileFieldDescriptor describes a rendered form field for registration or
// self-service account forms. It aliases PageProfileField so descriptors plug
// directly into templates.go's PageData.ProfileFields.
type ProfileFieldDescriptor = PageProfileField

// EffectiveFieldPolicy holds the resolved policy for a built-in OIDC or custom profile field.
type EffectiveFieldPolicy struct {
	FieldName    string
	Label        string
	FieldType    string
	Requirement  string // "hidden" | "optional" | "required"
	UserEditable bool
	IncludeInJWT bool
	IsCustom     bool
	Options      []string
}

type builtinFieldMeta struct {
	name      string
	label     string
	fieldType string
	maxLen    int
}

var reservedCustomFieldKeys = map[string]struct{}{
	"username":           {},
	"email":              {},
	"email_verified":     {},
	"preferred_username": {},
	"name":               {},
	"display_name":       {},
	"given_name":         {},
	"family_name":        {},
	"phone_number":       {},
	"address":            {},
	"locale":             {},
	"timezone":           {},
	"zoneinfo":           {},
	"sub":                {},
	"iss":                {},
	"aud":                {},
	"exp":                {},
	"iat":                {},
	"nbf":                {},
	"jti":                {},
	"roles":              {},
	"groups":             {},
	"amr":                {},
	"realm":              {},
}

// IsReservedProfileFieldKey reports whether key collides with a standard OIDC
// or JWT identity claim and must not be used as a custom profile field key.
func IsReservedProfileFieldKey(key string) bool {
	_, reserved := reservedCustomFieldKeys[strings.ToLower(strings.TrimSpace(key))]
	return reserved
}

var builtinProfileFields = []builtinFieldMeta{
	{name: "username", label: "Username", fieldType: "text", maxLen: 64},
	{name: "email", label: "Email address", fieldType: "email", maxLen: 254},
	{name: "display_name", label: "Display name", fieldType: "text", maxLen: maxProfileFieldValueLen},
	{name: "given_name", label: "First name", fieldType: "text", maxLen: maxProfileFieldValueLen},
	{name: "family_name", label: "Last name", fieldType: "text", maxLen: maxProfileFieldValueLen},
	{name: "phone_number", label: "Phone number", fieldType: "tel", maxLen: 64},
	{name: "address", label: "Address", fieldType: "text", maxLen: maxProfileLongValueLen},
	{name: "locale", label: "Locale", fieldType: "text", maxLen: 32},
	{name: "timezone", label: "Timezone", fieldType: "text", maxLen: 64},
}

var addressSubfields = []struct {
	key   string
	label string
}{
	{key: "address_formatted", label: "Formatted address"},
	{key: "address_street", label: "Street address"},
	{key: "address_locality", label: "City / locality"},
	{key: "address_region", label: "State / region"},
	{key: "address_postal_code", label: "Postal code"},
	{key: "address_country", label: "Country"},
}

func normalizeFieldRequirement(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case FieldRequirementRequired:
		return FieldRequirementRequired
	case FieldRequirementOptional:
		return FieldRequirementOptional
	default:
		return FieldRequirementHidden
	}
}

func effectiveEmailMode(policy *pb.HaloAuthPolicy) string {
	if policy == nil {
		return "optional"
	}
	switch strings.ToLower(strings.TrimSpace(policy.EmailMode)) {
	case "required_verified", "required_unverified", "optional", "none":
		return strings.ToLower(strings.TrimSpace(policy.EmailMode))
	default:
		return "optional"
	}
}

// ResolveProfileFieldPolicies computes the effective requirement, editability,
// and JWT inclusion for all built-in OIDC profile fields plus custom fields.
func ResolveProfileFieldPolicies(policy *pb.HaloAuthPolicy) map[string]EffectiveFieldPolicy {
	out := make(map[string]EffectiveFieldPolicy, len(builtinProfileFields)+8)
	emailMode := effectiveEmailMode(policy)

	for _, meta := range builtinProfileFields {
		req := FieldRequirementHidden
		editable := false
		switch meta.name {
		case "username":
			req = FieldRequirementRequired
			editable = false
		case "email":
			switch emailMode {
			case "required_verified", "required_unverified":
				req = FieldRequirementRequired
				editable = true
			case "optional":
				req = FieldRequirementOptional
				editable = true
			default:
				req = FieldRequirementHidden
				editable = false
			}
		}
		out[meta.name] = EffectiveFieldPolicy{
			FieldName:    meta.name,
			Label:        meta.label,
			FieldType:    meta.fieldType,
			Requirement:  req,
			UserEditable: editable,
		}
	}

	if policy == nil {
		return out
	}

	for _, fp := range policy.FieldPolicies {
		if fp == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(fp.FieldName))
		cur, ok := out[name]
		if !ok {
			continue
		}
		cur.Requirement = normalizeFieldRequirement(fp.Requirement)
		cur.UserEditable = fp.UserEditable
		cur.IncludeInJWT = fp.IncludeInJwt
		out[name] = cur
	}

	for _, cf := range policy.CustomFields {
		if cf == nil {
			continue
		}
		key := strings.TrimSpace(cf.Key)
		if key == "" || IsReservedProfileFieldKey(key) {
			continue
		}
		label := strings.TrimSpace(cf.Label)
		if label == "" {
			label = key
		}
		ft := strings.ToLower(strings.TrimSpace(cf.FieldType))
		switch ft {
		case "text", "email", "tel", "url", "select", "boolean":
		default:
			ft = "text"
		}
		out[key] = EffectiveFieldPolicy{
			FieldName:    key,
			Label:        label,
			FieldType:    ft,
			Requirement:  normalizeFieldRequirement(cf.Requirement),
			UserEditable: cf.UserEditable,
			IncludeInJWT: cf.IncludeInJwt,
			IsCustom:     true,
			Options:      append([]string(nil), cf.Options...),
		}
	}

	return out
}

// BuildProfileFieldDescriptors builds ordered UI descriptors for non-hidden
// OIDC profile fields (excluding core username/email inputs) and custom fields.
func BuildProfileFieldDescriptors(policy *pb.HaloAuthPolicy, user *pb.HaloUserRecord, isSelfService bool) []ProfileFieldDescriptor {
	resolved := ResolveProfileFieldPolicies(policy)
	var out []ProfileFieldDescriptor

	for _, meta := range builtinProfileFields {
		if meta.name == "username" || meta.name == "email" {
			continue
		}
		fp, ok := resolved[meta.name]
		if !ok || fp.Requirement == FieldRequirementHidden {
			continue
		}
		editable := true
		if isSelfService {
			editable = fp.UserEditable
		}
		if meta.name == "address" {
			var addr *pb.HaloAddress
			if user != nil {
				addr = user.Address
			}
			for _, sf := range addressSubfields {
				req := fp.Requirement == FieldRequirementRequired && sf.key == "address_formatted"
				out = append(out, ProfileFieldDescriptor{
					Key:       sf.key,
					Label:     sf.label,
					FieldType: "text",
					Required:  req,
					Editable:  editable,
					Value:     getAddressSubfield(addr, sf.key),
				})
			}
			continue
		}
		out = append(out, ProfileFieldDescriptor{
			Key:       meta.name,
			Label:     meta.label,
			FieldType: meta.fieldType,
			Required:  fp.Requirement == FieldRequirementRequired,
			Editable:  editable,
			Value:     getBuiltinFieldValue(user, meta.name),
		})
	}

	if policy != nil {
		for _, cf := range policy.CustomFields {
			if cf == nil {
				continue
			}
			key := strings.TrimSpace(cf.Key)
			if IsReservedProfileFieldKey(key) {
				continue
			}
			fp, ok := resolved[key]
			if !ok || !fp.IsCustom || fp.Requirement == FieldRequirementHidden {
				continue
			}
			editable := true
			if isSelfService {
				editable = fp.UserEditable
			}
			val := ""
			if user != nil && user.CustomFields != nil {
				val = user.CustomFields[key]
			}
			out = append(out, ProfileFieldDescriptor{
				Key:       key,
				Label:     fp.Label,
				FieldType: fp.FieldType,
				Options:   append([]string(nil), fp.Options...),
				Required:  fp.Requirement == FieldRequirementRequired,
				Editable:  editable,
				Value:     val,
			})
		}
	}

	return out
}

// ApplyAndValidateProfileForm reads profile & custom fields from r.Form,
// enforces hidden/optional/required/user_editable rules and type validation,
// and applies the validated values onto target.
func ApplyAndValidateProfileForm(r *http.Request, policy *pb.HaloAuthPolicy, target *pb.HaloUserRecord, isSelfService bool) error {
	if target == nil {
		return fmt.Errorf("target user is required")
	}
	resolved := ResolveProfileFieldPolicies(policy)

	readField := func(key string) (string, bool) {
		if r == nil {
			return "", false
		}
		if r.Form != nil {
			if vals, ok := r.Form["field_"+key]; ok {
				if len(vals) == 0 {
					return "", true
				}
				return strings.TrimSpace(vals[0]), true
			}
			if vals, ok := r.Form[key]; ok {
				if len(vals) == 0 {
					return "", true
				}
				return strings.TrimSpace(vals[0]), true
			}
		}
		return "", false
	}

	for _, meta := range builtinProfileFields {
		if meta.name == "username" || meta.name == "email" {
			continue
		}
		fp, ok := resolved[meta.name]
		if !ok || fp.Requirement == FieldRequirementHidden {
			continue
		}
		if isSelfService && !fp.UserEditable {
			continue
		}

		if meta.name == "address" {
			if err := applyAddressForm(readField, fp, target); err != nil {
				return err
			}
			continue
		}

		val, present := readField(meta.name)
		if !present && isSelfService {
			val = getBuiltinFieldValue(target, meta.name)
		}
		if fp.Requirement == FieldRequirementRequired && val == "" {
			return fmt.Errorf("%s is required", fp.Label)
		}
		if len(val) > meta.maxLen {
			return fmt.Errorf("%s exceeds maximum length (%d)", fp.Label, meta.maxLen)
		}
		if val != "" && strings.ContainsAny(val, "\r\n\x00") {
			return fmt.Errorf("%s contains invalid control characters", fp.Label)
		}
		if meta.name == "phone_number" && val != "" {
			if err := validatePhoneValue(val); err != nil {
				return fmt.Errorf("%s: %w", fp.Label, err)
			}
		}
		setBuiltinFieldValue(target, meta.name, val)
	}

	if policy != nil {
		for _, cf := range policy.CustomFields {
			if cf == nil {
				continue
			}
			key := strings.TrimSpace(cf.Key)
			if IsReservedProfileFieldKey(key) {
				return fmt.Errorf("custom field key %q is reserved", key)
			}
			fp, ok := resolved[key]
			if !ok || !fp.IsCustom || fp.Requirement == FieldRequirementHidden {
				continue
			}
			if isSelfService && !fp.UserEditable {
				continue
			}

			val, present := readField(key)
			if fp.FieldType == "boolean" {
				if !present {
					val = "false"
				} else {
					normBool, err := normalizeBoolField(val)
					if err != nil {
						return fmt.Errorf("%s: %w", fp.Label, err)
					}
					val = normBool
				}
				if fp.Requirement == FieldRequirementRequired && val != "true" {
					return fmt.Errorf("%s is required", fp.Label)
				}
			} else {
				if !present && isSelfService && target.CustomFields != nil {
					val = target.CustomFields[key]
				}
				if fp.Requirement == FieldRequirementRequired && val == "" {
					return fmt.Errorf("%s is required", fp.Label)
				}
				if err := validateTypedFieldValue(fp, val); err != nil {
					return fmt.Errorf("%s: %w", fp.Label, err)
				}
			}

			if target.CustomFields == nil {
				target.CustomFields = make(map[string]string)
			}
			if val == "" {
				delete(target.CustomFields, key)
			} else {
				target.CustomFields[key] = val
			}
		}
	}

	return nil
}

func applyAddressForm(readField func(string) (string, bool), fp EffectiveFieldPolicy, target *pb.HaloUserRecord) error {
	addr := &pb.HaloAddress{}
	if target.Address != nil {
		addr = proto.Clone(target.Address).(*pb.HaloAddress)
	}
	anySet := false
	for _, sf := range addressSubfields {
		v, ok := readField(sf.key)
		if !ok {
			continue
		}
		if len(v) > maxProfileLongValueLen {
			return fmt.Errorf("%s exceeds maximum length (%d)", sf.label, maxProfileLongValueLen)
		}
		if strings.ContainsAny(v, "\x00") {
			return fmt.Errorf("%s contains invalid characters", sf.label)
		}
		setAddressSubfield(addr, sf.key, v)
		if v != "" {
			anySet = true
		}
	}
	hasValue := addr.Formatted != "" || addr.StreetAddress != "" || addr.Locality != "" ||
		addr.Region != "" || addr.PostalCode != "" || addr.Country != ""
	if fp.Requirement == FieldRequirementRequired && !hasValue {
		return fmt.Errorf("%s is required", fp.Label)
	}
	if anySet || hasValue {
		target.Address = addr
	}
	return nil
}

func validateTypedFieldValue(fp EffectiveFieldPolicy, val string) error {
	if val == "" {
		return nil
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("contains invalid control characters")
	}
	maxLen := maxProfileFieldValueLen
	if fp.FieldType == "url" {
		maxLen = maxProfileLongValueLen
	}
	if len(val) > maxLen {
		return fmt.Errorf("exceeds maximum length (%d)", maxLen)
	}
	switch fp.FieldType {
	case "email":
		if strings.Contains(val, ",") {
			return fmt.Errorf("must be a valid email address")
		}
		parsed, err := mail.ParseAddress(val)
		if err != nil || parsed.Address == "" || !strings.Contains(parsed.Address, "@") {
			return fmt.Errorf("must be a valid email address")
		}
	case "tel":
		return validatePhoneValue(val)
	case "url":
		u, err := url.Parse(val)
		if err != nil || u.Host == "" {
			return fmt.Errorf("must be a valid URL")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && scheme != "http" {
			return fmt.Errorf("URL scheme must be https or http")
		}
	case "select":
		matched := false
		for _, opt := range fp.Options {
			if opt == val {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("must be one of the allowed options")
		}
	}
	return nil
}

func validatePhoneValue(v string) error {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < '0' || c > '9') && c != '+' && c != '-' && c != ' ' && c != '(' && c != ')' && c != '.' {
			return fmt.Errorf("contains invalid phone character %q", c)
		}
	}
	return nil
}

func normalizeBoolField(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "on", "yes":
		return "true", nil
	case "false", "0", "off", "no", "":
		return "false", nil
	default:
		return "", fmt.Errorf("must be true or false")
	}
}

func getBuiltinFieldValue(user *pb.HaloUserRecord, name string) string {
	if user == nil {
		return ""
	}
	switch name {
	case "display_name":
		return user.DisplayName
	case "given_name":
		return user.GivenName
	case "family_name":
		return user.FamilyName
	case "phone_number":
		return user.PhoneNumber
	case "locale":
		return user.Locale
	case "timezone":
		return user.Timezone
	default:
		return ""
	}
}

func setBuiltinFieldValue(user *pb.HaloUserRecord, name, val string) {
	switch name {
	case "display_name":
		user.DisplayName = val
	case "given_name":
		user.GivenName = val
	case "family_name":
		user.FamilyName = val
	case "phone_number":
		user.PhoneNumber = val
	case "locale":
		user.Locale = val
	case "timezone":
		user.Timezone = val
	}
}

func getAddressSubfield(addr *pb.HaloAddress, key string) string {
	if addr == nil {
		return ""
	}
	switch key {
	case "address_formatted":
		return addr.Formatted
	case "address_street":
		return addr.StreetAddress
	case "address_locality":
		return addr.Locality
	case "address_region":
		return addr.Region
	case "address_postal_code":
		return addr.PostalCode
	case "address_country":
		return addr.Country
	default:
		return ""
	}
}

func setAddressSubfield(addr *pb.HaloAddress, key, val string) {
	switch key {
	case "address_formatted":
		addr.Formatted = val
	case "address_street":
		addr.StreetAddress = val
	case "address_locality":
		addr.Locality = val
	case "address_region":
		addr.Region = val
	case "address_postal_code":
		addr.PostalCode = val
	case "address_country":
		addr.Country = val
	}
}
