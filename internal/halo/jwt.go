package halo

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/golang-jwt/jwt/v5"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
)

const (
	JWTAlgES256         = "ES256"
	JWTAlgRS256         = "RS256"
	JWTAlgEdDSA         = "EdDSA"
	defaultJWTTTLSec    = 300
	defaultJWTHeader    = "X-Halo-JWT"
	defaultKeyGrace     = 24 * time.Hour
	maxJWTCacheDuration = 60 * time.Second
)

// GenerateSigningKey generates a new ES256 (P-256), RS256 (RSA-2048), or EdDSA (Ed25519)
// signing key with PKCS#8 private key DER, RFC 7638 thumbprint kid, and public JWK JSON.
func GenerateSigningKey(algorithm string) (*pb.HaloSigningKey, error) {
	alg := strings.TrimSpace(algorithm)
	if alg == "" {
		alg = JWTAlgES256
	}

	var (
		privKey any
		jwk     map[string]string
		thumb   string
	)
	switch alg {
	case JWTAlgES256:
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ES256 key: %w", err)
		}
		privKey = ecKey
		pubBytes, err := ecKey.PublicKey.Bytes()
		if err != nil || len(pubBytes) != 65 || pubBytes[0] != 0x04 {
			return nil, fmt.Errorf("encode ES256 public key: %w", err)
		}
		xB64 := base64.RawURLEncoding.EncodeToString(pubBytes[1:33])
		yB64 := base64.RawURLEncoding.EncodeToString(pubBytes[33:65])
		// RFC 7638 canonical JSON order for EC keys: crv, kty, x, y
		canon := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, xB64, yB64)
		sum := sha256.Sum256([]byte(canon))
		thumb = "halo_" + base64.RawURLEncoding.EncodeToString(sum[:12])
		jwk = map[string]string{
			"kty": "EC",
			"crv": "P-256",
			"x":   xB64,
			"y":   yB64,
			"use": "sig",
			"alg": JWTAlgES256,
			"kid": thumb,
		}
	case JWTAlgRS256:
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate RS256 key: %w", err)
		}
		privKey = rsaKey
		nB64 := base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes())
		eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes())
		// RFC 7638 canonical JSON order for RSA keys: e, kty, n
		canon := fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, eB64, nB64)
		sum := sha256.Sum256([]byte(canon))
		thumb = "halo_" + base64.RawURLEncoding.EncodeToString(sum[:12])
		jwk = map[string]string{
			"kty": "RSA",
			"n":   nB64,
			"e":   eB64,
			"use": "sig",
			"alg": JWTAlgRS256,
			"kid": thumb,
		}
	case JWTAlgEdDSA:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate EdDSA key: %w", err)
		}
		privKey = priv
		xB64 := base64.RawURLEncoding.EncodeToString(pub)
		// RFC 7638 canonical JSON order for OKP keys: crv, kty, x
		canon := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, xB64)
		sum := sha256.Sum256([]byte(canon))
		thumb = "halo_" + base64.RawURLEncoding.EncodeToString(sum[:12])
		jwk = map[string]string{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   xB64,
			"use": "sig",
			"alg": JWTAlgEdDSA,
			"kid": thumb,
		}
	default:
		return nil, fmt.Errorf("unsupported halo jwt algorithm %q (want ES256, RS256, or EdDSA)", alg)
	}

	der, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("marshal pkcs8 private key: %w", err)
	}
	jwkBytes, err := json.Marshal(jwk)
	if err != nil {
		return nil, fmt.Errorf("marshal public jwk: %w", err)
	}
	return &pb.HaloSigningKey{
		Kid:           thumb,
		Algorithm:     alg,
		PrivateKeyDer: der,
		PublicJwkJson: string(jwkBytes),
		CreatedAtUnix: time.Now().Unix(),
		Primary:       true,
	}, nil
}

// RotateSigningKey generates a fresh primary signing key for realm, demotes active
// keys to retiring with a grace period, and prunes already-expired retiring keys.
func RotateSigningKey(realm *pb.HaloRealm, algorithm string, graceDuration time.Duration) (*pb.HaloRealm, *pb.HaloSigningKey, error) {
	if realm == nil {
		return nil, nil, fmt.Errorf("realm is required")
	}
	alg := strings.TrimSpace(algorithm)
	if alg == "" {
		alg = strings.TrimSpace(realm.JwtAlgorithm)
	}
	if alg == "" {
		alg = JWTAlgES256
	}
	if graceDuration <= 0 {
		graceDuration = defaultKeyGrace
	}

	newKey, err := GenerateSigningKey(alg)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()
	nowUnix := now.Unix()
	retireUnix := now.Add(graceDuration).Unix()

	cp := proto.Clone(realm).(*pb.HaloRealm)
	var kept []*pb.HaloSigningKey
	for _, k := range cp.SigningKeys {
		if k == nil {
			continue
		}
		if k.RetireAtUnix > 0 && k.RetireAtUnix <= nowUnix {
			continue
		}
		if k.Primary {
			k.Primary = false
			if k.RetireAtUnix == 0 || k.RetireAtUnix > retireUnix {
				k.RetireAtUnix = retireUnix
			}
		}
		kept = append(kept, k)
	}
	kept = append(kept, newKey)
	cp.SigningKeys = kept
	cp.JwtAlgorithm = alg
	cp.UpdatedAtUnix = nowUnix
	return cp, newKey, nil
}

func selectActiveSigningKey(realm *pb.HaloRealm, nowUnix int64) (*pb.HaloSigningKey, error) {
	return selectActiveSigningKeyByAlg(realm, "", nowUnix)
}

// selectActiveSigningKeyByAlg selects an active non-expired signing key for realm.
// When preferredAlg is empty, it prefers the primary key (falling back to the first
// active key). When preferredAlg is explicit, it requires an active key matching that
// algorithm (preferring primary if multiple exist) and returns an error if none exists.
func selectActiveSigningKeyByAlg(realm *pb.HaloRealm, preferredAlg string, nowUnix int64) (*pb.HaloSigningKey, error) {
	if realm == nil || len(realm.SigningKeys) == 0 {
		return nil, fmt.Errorf("realm has no signing keys")
	}
	wantAlg := strings.TrimSpace(preferredAlg)
	var fallback *pb.HaloSigningKey
	for _, k := range realm.SigningKeys {
		if k == nil || len(k.PrivateKeyDer) == 0 {
			continue
		}
		if k.RetireAtUnix > 0 && k.RetireAtUnix <= nowUnix {
			continue
		}
		kAlg := strings.TrimSpace(k.Algorithm)
		if kAlg == "" {
			kAlg = JWTAlgES256
		}
		if wantAlg != "" && kAlg != wantAlg {
			continue
		}
		if k.Primary {
			return k, nil
		}
		if fallback == nil {
			fallback = k
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	if wantAlg != "" {
		return nil, fmt.Errorf("realm has no active signing key for algorithm %q", wantAlg)
	}
	return nil, fmt.Errorf("realm has no active signing key")
}

func parseSigningKey(k *pb.HaloSigningKey) (jwt.SigningMethod, crypto.Signer, error) {
	priv, err := x509.ParsePKCS8PrivateKey(k.PrivateKeyDer)
	if err != nil {
		return nil, nil, fmt.Errorf("parse pkcs8 key %s: %w", k.Kid, err)
	}
	switch k.Algorithm {
	case "", JWTAlgES256:
		ecKey, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("key %s is not ECDSA", k.Kid)
		}
		return jwt.SigningMethodES256, ecKey, nil
	case JWTAlgRS256:
		rsaKey, ok := priv.(*rsa.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("key %s is not RSA", k.Kid)
		}
		return jwt.SigningMethodRS256, rsaKey, nil
	case JWTAlgEdDSA:
		edKey, ok := priv.(ed25519.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("key %s is not Ed25519", k.Kid)
		}
		return jwt.SigningMethodEdDSA, edKey, nil
	default:
		return nil, nil, fmt.Errorf("unsupported algorithm %q", k.Algorithm)
	}
}

// MintJWT builds and signs a short-lived JWS identity token for (realm, user, amr),
// honoring Store's bounded cache (TTL = min(jwt_ttl/2, 60s)).
func MintJWT(store *Store, realm *pb.HaloRealm, user *pb.HaloUserRecord, amr []string, now time.Time) (string, error) {
	if realm == nil || user == nil {
		return "", fmt.Errorf("realm and user are required")
	}
	key, err := selectActiveSigningKey(realm, now.Unix())
	if err != nil {
		return "", err
	}

	cleanAMR := sanitizeAMR(amr)
	cacheKey := fmt.Sprintf("%s|%s|%d|%s|%s",
		realm.Id, user.Id, user.SessionEpoch, strings.Join(cleanAMR, ","), key.Kid)
	if store != nil {
		if cached, ok := store.getCachedJWT(cacheKey, now); ok {
			return cached, nil
		}
	}

	method, signer, err := parseSigningKey(key)
	if err != nil {
		return "", err
	}

	ttlSec := int(realm.JwtTtlSeconds)
	if ttlSec <= 0 {
		ttlSec = defaultJWTTTLSec
	}
	ttl := time.Duration(ttlSec) * time.Second

	issuer := strings.TrimSpace(realm.JwtIssuer)
	if issuer == "" {
		issuer = "halo:" + realm.Id
	}

	claims := jwt.MapClaims{
		"iss":            issuer,
		"sub":            user.Id,
		"iat":            now.Unix(),
		"exp":            now.Add(ttl).Unix(),
		"jti":            ulid.Make().String(),
		"realm":          realm.Id,
		"email_verified": user.EmailVerified,
	}
	if aud := strings.TrimSpace(realm.JwtAudience); aud != "" {
		claims["aud"] = aud
	}
	if user.Username != "" {
		claims["preferred_username"] = user.Username
	}
	if user.Email != "" {
		claims["email"] = user.Email
	}
	if len(user.Roles) > 0 {
		roles := make([]string, len(user.Roles))
		copy(roles, user.Roles)
		claims["roles"] = roles
	}
	if len(user.Groups) > 0 {
		groups := make([]string, len(user.Groups))
		copy(groups, user.Groups)
		claims["groups"] = groups
	}
	if len(cleanAMR) > 0 {
		claims["amr"] = cleanAMR
	}

	applyProfileClaims(claims, realm.AuthPolicy, user)

	tok := jwt.NewWithClaims(method, claims)
	tok.Header["kid"] = key.Kid
	signed, err := tok.SignedString(signer)
	if err != nil {
		return "", fmt.Errorf("sign halo jwt: %w", err)
	}

	if store != nil {
		cacheTTL := ttl / 2
		if cacheTTL > maxJWTCacheDuration {
			cacheTTL = maxJWTCacheDuration
		}
		if cacheTTL > 0 {
			store.putCachedJWT(cacheKey, realm.Id, user.Id, signed, now.Add(cacheTTL), now)
		}
	}
	return signed, nil
}

func applyProfileClaims(claims jwt.MapClaims, policy *pb.HaloAuthPolicy, user *pb.HaloUserRecord) {
	if policy == nil || user == nil {
		return
	}
	for _, fp := range policy.FieldPolicies {
		if fp == nil || !fp.IncludeInJwt || fp.Requirement == "hidden" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(fp.FieldName)) {
		case "display_name", "name":
			if user.DisplayName != "" {
				claims["name"] = user.DisplayName
			}
		case "given_name":
			if user.GivenName != "" {
				claims["given_name"] = user.GivenName
			}
		case "family_name":
			if user.FamilyName != "" {
				claims["family_name"] = user.FamilyName
			}
		case "phone_number":
			if user.PhoneNumber != "" {
				claims["phone_number"] = user.PhoneNumber
			}
		case "address":
			if user.Address != nil {
				addr := map[string]string{}
				if user.Address.Formatted != "" {
					addr["formatted"] = user.Address.Formatted
				}
				if user.Address.StreetAddress != "" {
					addr["street_address"] = user.Address.StreetAddress
				}
				if user.Address.Locality != "" {
					addr["locality"] = user.Address.Locality
				}
				if user.Address.Region != "" {
					addr["region"] = user.Address.Region
				}
				if user.Address.PostalCode != "" {
					addr["postal_code"] = user.Address.PostalCode
				}
				if user.Address.Country != "" {
					addr["country"] = user.Address.Country
				}
				if len(addr) > 0 {
					claims["address"] = addr
				}
			}
		case "locale":
			if user.Locale != "" {
				claims["locale"] = user.Locale
			}
		case "timezone", "zoneinfo":
			if user.Timezone != "" {
				claims["zoneinfo"] = user.Timezone
			}
		}
	}
	for _, cf := range policy.CustomFields {
		if cf == nil || !cf.IncludeInJwt || cf.Requirement == "hidden" || cf.Key == "" {
			continue
		}
		key := strings.TrimSpace(cf.Key)
		if key == "" || IsReservedJWTClaimKey(key) {
			continue
		}
		val, ok := user.CustomFields[cf.Key]
		if !ok && key != cf.Key {
			val, ok = user.CustomFields[key]
		}
		if ok && val != "" {
			claims[key] = val
		}
	}
}

// IsReservedJWTClaimKey reports whether key is a registered JWT or standard
// OIDC claim name that custom profile fields must never overwrite.
func IsReservedJWTClaimKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "iss", "sub", "aud", "exp", "iat", "nbf", "jti",
		"realm", "roles", "groups", "amr",
		"email", "email_verified", "preferred_username",
		"name", "given_name", "family_name",
		"phone_number", "address", "locale", "zoneinfo":
		return true
	default:
		return false
	}
}

// VerifyJWT parses and verifies a Halo JWS against all non-expired keys in realm.
func VerifyJWT(tokenStr string, realm *pb.HaloRealm, now time.Time) (jwt.MapClaims, error) {
	if realm == nil {
		return nil, fmt.Errorf("realm is required")
	}
	nowUnix := now.Unix()
	expectedIssuer := strings.TrimSpace(realm.JwtIssuer)
	if expectedIssuer == "" {
		expectedIssuer = "halo:" + realm.Id
	}
	opts := []jwt.ParserOption{
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithValidMethods([]string{JWTAlgES256, JWTAlgRS256, JWTAlgEdDSA}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(expectedIssuer),
	}
	if expectedAud := strings.TrimSpace(realm.JwtAudience); expectedAud != "" {
		opts = append(opts, jwt.WithAudience(expectedAud))
	}
	parsed, err := jwt.Parse(tokenStr, func(tok *jwt.Token) (any, error) {
		if typ, _ := tok.Header["typ"].(string); strings.EqualFold(typ, "at+jwt") {
			return nil, fmt.Errorf("oidc access token cannot be used as halo identity jwt")
		}
		kid, _ := tok.Header["kid"].(string)
		kid = strings.TrimSpace(kid)
		if kid == "" {
			return nil, fmt.Errorf("missing jwt kid header")
		}
		for _, k := range realm.SigningKeys {
			if k == nil || (k.RetireAtUnix > 0 && k.RetireAtUnix <= nowUnix) {
				continue
			}
			if k.Kid != kid {
				continue
			}
			method, signer, err := parseSigningKey(k)
			if err != nil {
				return nil, err
			}
			if tok.Method.Alg() != method.Alg() {
				return nil, fmt.Errorf("unexpected signing method %s", tok.Method.Alg())
			}
			return signer.Public(), nil
		}
		return nil, fmt.Errorf("no matching active signing key for kid %q", kid)
	}, opts...)
	if err != nil {
		return nil, err
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok || !parsed.Valid {
		return nil, fmt.Errorf("invalid jwt claims")
	}
	if realmClaim, _ := claims["realm"].(string); realmClaim != realm.Id {
		return nil, fmt.Errorf("jwt realm claim mismatch")
	}
	return claims, nil
}
