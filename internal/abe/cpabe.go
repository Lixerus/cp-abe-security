// Package abe wraps the gofe Multi-Authority Attribute-Based Encryption
// (MA-ABE) library, providing high-level functions for key generation,
// encryption, and decryption of Data Encryption Keys (DEKs) under
// Ciphertext-Policy ABE. This is the cryptographic core of the proxy:
// it determines who can decrypt objects based on attribute policies.
package abe

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/fentec-project/bn256"
	"github.com/fentec-project/gofe/abe"
	"github.com/fentec-project/gofe/data"
)

// GlobalParams holds the MA-ABE scheme parameters shared across all
// authorities. It is created once during setup and must be available
// to all parties (authorities, encryptor, decryptor).
type GlobalParams struct {
	M *abe.MAABE
}

// Authority represents a single attribute authority that governs a set
// of attributes. Each authority has its own public/secret key pair
// for issuing attribute-specific keys to users.
type Authority struct {
	Auth *abe.MAABEAuth
}

// UserKey holds the decryption keys issued to a user, bound to their
// Global ID (GID). The Keys slice contains one MAABEKey per attribute
// that the user has been granted across all authorities.
type UserKey struct {
	GID  string
	Keys []*abe.MAABEKey
}

// Ciphertext stores the encrypted DEK along with the ABE policy and
// all cryptographic material (bilinear group elements) needed for
// decryption. The Msp field encodes the access structure as a
// Monotone Span Program derived from the policy Boolean expression.
type Ciphertext struct {
	Policy string
	C0     *bn256.GT
	C1x    map[string]*bn256.GT
	C2x    map[string]*bn256.G2
	C3x    map[string]*bn256.G2
	Msp    *abe.MSP
	SymEnc []byte
	Iv     []byte
}

// NewGlobalParams creates a fresh MA-ABE scheme instance with
// randomly generated system parameters. This is the entry point
// for all ABE operations. Must be called before creating authorities.
func NewGlobalParams() *GlobalParams {
	return &GlobalParams{M: abe.NewMAABE()}
}

// NewAuthority creates a new attribute authority. Steps:
//  1. Call MAABE.NewMAABEAuth with the authority ID and attributes.
//  2. This generates the authority's public key (PK) and secret key (SK).
// The returned Authority can issue keys for its governed attributes.
func NewAuthority(gp *GlobalParams, id string, attribs []string) (*Authority, error) {
	auth, err := gp.M.NewMAABEAuth(id, attribs)
	if err != nil {
		return nil, fmt.Errorf("abe: failed to create authority: %w", err)
	}
	return &Authority{Auth: auth}, nil
}

// IssueUserKey generates a UserKey for the given user GID and attribute
// set. Steps:
//  1. For each authority, compute the intersection of authority attributes
//     with the user's requested attributes.
//  2. Call GenerateAttribKeys for each matching authority.
//  3. Aggregate all attribute keys into a single UserKey.
// The user can decrypt any ciphertext whose policy is satisfied by
// their attribute set.
func IssueUserKey(gp *GlobalParams, auths []*Authority, userGID string, userAttribs []string) (*UserKey, error) {
	if len(auths) == 0 || len(userAttribs) == 0 {
		return nil, fmt.Errorf("abe: empty authorities or user attributes")
	}

	keys := make([]*abe.MAABEKey, 0)
	for _, a := range auths {
		userAttribsForAuth := intersectAttribs(a.Auth.Pk.Attribs, userAttribs)
		if len(userAttribsForAuth) == 0 {
			continue
		}
		k, err := a.Auth.GenerateAttribKeys(userGID, userAttribsForAuth)
		if err != nil {
			return nil, fmt.Errorf("abe: failed to issue user key: %w", err)
		}
		keys = append(keys, k...)
	}

	if len(keys) == 0 {
		return nil, fmt.Errorf("abe: no authorities matched user attributes")
	}

	return &UserKey{GID: userGID, Keys: keys}, nil
}

// intersectAttribs computes set intersection of authority attributes
// and user attributes. Only attributes the authority governs can be
// issued to the user, so the intersection limits key generation to
// attributes the authority is authorized to issue.
func intersectAttribs(authorityAttribs, userAttribs []string) []string {
	userSet := make(map[string]bool, len(userAttribs))
	for _, a := range userAttribs {
		userSet[a] = true
	}
	result := make([]string, 0)
	for _, a := range authorityAttribs {
		if userSet[a] {
			result = append(result, a)
		}
	}
	return result
}

// EncryptDEK encrypts a DEK under an ABE policy string. Steps:
//  1. Parse the Boolean policy expression into an MSP (Monotone Span
//     Program) matrix using BooleanToMSP.
//  2. Base64-encode the DEK (gofe operates on strings).
//  3. Call MAABE.Encrypt with the message, MSP, and public keys.
//  4. Copy the resulting ciphertext components into our Ciphertext struct.
// The policy syntax is a Boolean expression like "(dept:finance AND clearance:secret)".
func EncryptDEK(gp *GlobalParams, policy string, pks []*abe.MAABEPubKey, dek []byte) (*Ciphertext, error) {
	msp, err := abe.BooleanToMSP(policy, false)
	if err != nil {
		return nil, fmt.Errorf("abe: invalid policy syntax: %w", err)
	}
	if len(pks) == 0 {
		return nil, fmt.Errorf("abe: no public keys provided")
	}
	if len(dek) == 0 {
		return nil, fmt.Errorf("abe: empty DEK")
	}
	msg := base64.StdEncoding.EncodeToString(dek)
	ct, err := gp.M.Encrypt(msg, msp, pks)
	if err != nil {
		return nil, fmt.Errorf("abe: encryption failed: %w", err)
	}
	c1x := make(map[string]*bn256.GT)
	c2x := make(map[string]*bn256.G2)
	c3x := make(map[string]*bn256.G2)
	for k, v := range ct.C1x {
		c1x[k] = new(bn256.GT).Set(v)
	}
	for k, v := range ct.C2x {
		c2x[k] = new(bn256.G2).Set(v)
	}
	for k, v := range ct.C3x {
		c3x[k] = new(bn256.G2).Set(v)
	}
	return &Ciphertext{
		Policy: policy,
		C0:     new(bn256.GT).Set(ct.C0),
		C1x:    c1x,
		C2x:    c2x,
		C3x:    c3x,
		Msp:    ct.Msp,
		SymEnc: ct.SymEnc,
		Iv:     ct.Iv,
	}, nil
}

// DecryptDEK recovers the original DEK from a ciphertext using the
// user's key. Steps:
//  1. Reconstruct a gofe MAABECipher from our Ciphertext fields.
//  2. Call MAABE.Decrypt, which evaluates the MSP against the user's keys.
//  3. Base64-decode the recovered message back to the DEK bytes.
// Returns an error if the user's attributes do not satisfy the policy
// (access denied).
func DecryptDEK(gp *GlobalParams, ct *Ciphertext, userKey *UserKey) ([]byte, error) {
	if len(userKey.Keys) == 0 {
		return nil, fmt.Errorf("abe: empty user key")
	}

	ctMaabe := &abe.MAABECipher{
		C0:     ct.C0,
		C1x:    ct.C1x,
		C2x:    ct.C2x,
		C3x:    ct.C3x,
		Msp:    ct.Msp,
		SymEnc: ct.SymEnc,
		Iv:     ct.Iv,
	}

	msg, err := gp.M.Decrypt(ctMaabe, userKey.Keys)
	if err != nil {
		return nil, fmt.Errorf("abe: decryption failed: %w", err)
	}

	dek, err := base64.StdEncoding.DecodeString(msg)
	if err != nil {
		return nil, fmt.Errorf("abe: failed to decode decrypted DEK: %w", err)
	}

	return dek, nil
}

// ---------------------------------------------------------------------------
// Binary serialization: UserKey
// Format: [GID_len:4][GID_bytes][num_keys:4][key_0...key_N]
// Each key: [attrib_len:4][attrib_bytes][key_bytes_len:4][key_bytes]
// All integers are big-endian uint32.
// ---------------------------------------------------------------------------

func (uk *UserKey) MarshalBinary() ([]byte, error) {
	var buf bytes.Buffer

	gidBytes := []byte(uk.GID)
	binary.Write(&buf, binary.BigEndian, uint32(len(gidBytes)))
	buf.Write(gidBytes)

	binary.Write(&buf, binary.BigEndian, uint32(len(uk.Keys)))
	for _, k := range uk.Keys {
		attribBytes := []byte(k.Attrib)
		binary.Write(&buf, binary.BigEndian, uint32(len(attribBytes)))
		buf.Write(attribBytes)

		keyBytes := k.Key.Marshal()
		binary.Write(&buf, binary.BigEndian, uint32(len(keyBytes)))
		buf.Write(keyBytes)
	}

	return buf.Bytes(), nil
}

func (uk *UserKey) UnmarshalBinary(data []byte) error {
	buf := bytes.NewReader(data)

	var gidLen uint32
	if err := binary.Read(buf, binary.BigEndian, &gidLen); err != nil {
		return fmt.Errorf("abe: failed to read GID length: %w", err)
	}
	gidBytes := make([]byte, gidLen)
	if _, err := buf.Read(gidBytes); err != nil {
		return fmt.Errorf("abe: failed to read GID: %w", err)
	}
	uk.GID = string(gidBytes)

	var numKeys uint32
	if err := binary.Read(buf, binary.BigEndian, &numKeys); err != nil {
		return fmt.Errorf("abe: failed to read key count: %w", err)
	}
	uk.Keys = make([]*abe.MAABEKey, numKeys)
	for i := uint32(0); i < numKeys; i++ {
		var attribLen uint32
		if err := binary.Read(buf, binary.BigEndian, &attribLen); err != nil {
			return fmt.Errorf("abe: failed to read attrib length: %w", err)
		}
		attribBytes := make([]byte, attribLen)
		if _, err := buf.Read(attribBytes); err != nil {
			return fmt.Errorf("abe: failed to read attrib: %w", err)
		}

		var keyLen uint32
		if err := binary.Read(buf, binary.BigEndian, &keyLen); err != nil {
			return fmt.Errorf("abe: failed to read key length: %w", err)
		}
		keyBytes := make([]byte, keyLen)
		if _, err := buf.Read(keyBytes); err != nil {
			return fmt.Errorf("abe: failed to read key: %w", err)
		}

		g1 := new(bn256.G1)
		if _, err := g1.Unmarshal(keyBytes); err != nil {
			return fmt.Errorf("abe: failed to unmarshal G1 key: %w", err)
		}

		uk.Keys[i] = &abe.MAABEKey{
			Gid:   uk.GID,
			Attrib: string(attribBytes),
			Key:   g1,
		}
	}

	return nil
}

// ---------------------------------------------------------------------------
// BN256 group element marshaling helpers
// ---------------------------------------------------------------------------

func marshalGt(m *bn256.GT) []byte {
	return m.Marshal()
}

func unmarshalGt(b []byte) (*bn256.GT, error) {
	gt := new(bn256.GT)
	_, err := gt.Unmarshal(b)
	if err != nil {
		return nil, err
	}
	return gt, nil
}

func marshalG2(m *bn256.G2) []byte {
	return m.Marshal()
}

func unmarshalG2(b []byte) (*bn256.G2, error) {
	g2 := new(bn256.G2)
	_, err := g2.Unmarshal(b)
	if err != nil {
		return nil, err
	}
	return g2, nil
}

// ---------------------------------------------------------------------------
// Length-prefixed binary I/O helpers
// ---------------------------------------------------------------------------

func writeBytes(buf *bytes.Buffer, b []byte) {
	binary.Write(buf, binary.BigEndian, uint32(len(b)))
	buf.Write(b)
}

func readBytes(buf *bytes.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(buf, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	b := make([]byte, n)
	if _, err := buf.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func writeString(buf *bytes.Buffer, s string) {
	writeBytes(buf, []byte(s))
}

func readString(buf *bytes.Reader) (string, error) {
	b, err := readBytes(buf)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func writeStringMapGt(buf *bytes.Buffer, m map[string]*bn256.GT) error {
	binary.Write(buf, binary.BigEndian, uint32(len(m)))
	for k, v := range m {
		writeString(buf, k)
		writeBytes(buf, marshalGt(v))
	}
	return nil
}

func readStringMapGt(buf *bytes.Reader) (map[string]*bn256.GT, error) {
	var n uint32
	if err := binary.Read(buf, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	m := make(map[string]*bn256.GT, n)
	for i := uint32(0); i < n; i++ {
		k, err := readString(buf)
		if err != nil {
			return nil, err
		}
		b, err := readBytes(buf)
		if err != nil {
			return nil, err
		}
		v, err := unmarshalGt(b)
		if err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, nil
}

func writeStringMapG2(buf *bytes.Buffer, m map[string]*bn256.G2) error {
	binary.Write(buf, binary.BigEndian, uint32(len(m)))
	for k, v := range m {
		writeString(buf, k)
		writeBytes(buf, marshalG2(v))
	}
	return nil
}

func readStringMapG2(buf *bytes.Reader) (map[string]*bn256.G2, error) {
	var n uint32
	if err := binary.Read(buf, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	m := make(map[string]*bn256.G2, n)
	for i := uint32(0); i < n; i++ {
		k, err := readString(buf)
		if err != nil {
			return nil, err
		}
		b, err := readBytes(buf)
		if err != nil {
			return nil, err
		}
		v, err := unmarshalG2(b)
		if err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// Binary serialization: Ciphertext
// Format: [policy][C0][C1x_map][C2x_map][C3x_map][MSP][SymEnc][Iv]
// ---------------------------------------------------------------------------

func (ct *Ciphertext) MarshalBinary() ([]byte, error) {
	var buf bytes.Buffer

	writeString(&buf, ct.Policy)
	writeBytes(&buf, marshalGt(ct.C0))

	if err := writeStringMapGt(&buf, ct.C1x); err != nil {
		return nil, err
	}
	if err := writeStringMapG2(&buf, ct.C2x); err != nil {
		return nil, err
	}
	if err := writeStringMapG2(&buf, ct.C3x); err != nil {
		return nil, err
	}

	if err := marshalMsp(&buf, ct.Msp); err != nil {
		return nil, err
	}

	writeBytes(&buf, ct.SymEnc)
	writeBytes(&buf, ct.Iv)

	return buf.Bytes(), nil
}

func (ct *Ciphertext) UnmarshalBinary(data []byte) error {
	buf := bytes.NewReader(data)

	var err error
	ct.Policy, err = readString(buf)
	if err != nil {
		return fmt.Errorf("abe: failed to read policy: %w", err)
	}

	c0Bytes, err := readBytes(buf)
	if err != nil {
		return fmt.Errorf("abe: failed to read C0: %w", err)
	}
	ct.C0, err = unmarshalGt(c0Bytes)
	if err != nil {
		return fmt.Errorf("abe: failed to unmarshal C0: %w", err)
	}

	ct.C1x, err = readStringMapGt(buf)
	if err != nil {
		return fmt.Errorf("abe: failed to read C1x: %w", err)
	}
	ct.C2x, err = readStringMapG2(buf)
	if err != nil {
		return fmt.Errorf("abe: failed to read C2x: %w", err)
	}
	ct.C3x, err = readStringMapG2(buf)
	if err != nil {
		return fmt.Errorf("abe: failed to read C3x: %w", err)
	}

	ct.Msp = &abe.MSP{}
	if err := unmarshalMsp(buf, ct.Msp); err != nil {
		return fmt.Errorf("abe: failed to read MSP: %w", err)
	}

	ct.SymEnc, err = readBytes(buf)
	if err != nil {
		return fmt.Errorf("abe: failed to read SymEnc: %w", err)
	}
	ct.Iv, err = readBytes(buf)
	if err != nil {
		return fmt.Errorf("abe: failed to read Iv: %w", err)
	}

	return nil
}

// ---------------------------------------------------------------------------
// MSP (Monotone Span Program) serialization
// The MSP matrix may contain negative big.Int values. Since big.Int.Bytes()
// returns only the absolute value (losing sign), we encode a sign byte
// before each element: 0x00 = positive, 0x01 = negative.
// ---------------------------------------------------------------------------

func marshalMsp(buf *bytes.Buffer, msp *abe.MSP) error {
	if msp == nil {
		binary.Write(buf, binary.BigEndian, uint32(0))
		return nil
	}

	var matBuf bytes.Buffer
	rows := len(msp.Mat)
	cols := 0
	if rows > 0 {
		cols = len(msp.Mat[0])
	}
	binary.Write(&matBuf, binary.BigEndian, uint32(rows))
	binary.Write(&matBuf, binary.BigEndian, uint32(cols))
	for i := 0; i < rows; i++ {
		for j := 0; j < cols; j++ {
			val := msp.Mat[i][j]
			var signByte byte
			if val.Sign() < 0 {
				signByte = 1
			}
			writeBytes(&matBuf, []byte{signByte})
			writeBytes(&matBuf, val.Bytes())
		}
	}

	binary.Write(buf, binary.BigEndian, uint32(matBuf.Len()))
	buf.Write(matBuf.Bytes())

	binary.Write(buf, binary.BigEndian, uint32(len(msp.RowToAttrib)))
	for _, attr := range msp.RowToAttrib {
		writeString(buf, attr)
	}

	return nil
}

func unmarshalMsp(buf *bytes.Reader, msp *abe.MSP) error {
	var matLen uint32
	if err := binary.Read(buf, binary.BigEndian, &matLen); err != nil {
		return fmt.Errorf("failed to read mat length: %w", err)
	}
	if matLen == 0 {
		return nil
	}

	matBytes := make([]byte, matLen)
	if _, err := buf.Read(matBytes); err != nil {
		return fmt.Errorf("failed to read mat: %w", err)
	}
	matReader := bytes.NewReader(matBytes)

	var rows, cols uint32
	if err := binary.Read(matReader, binary.BigEndian, &rows); err != nil {
		return err
	}
	if err := binary.Read(matReader, binary.BigEndian, &cols); err != nil {
		return err
	}

	mat := make(data.Matrix, rows)
	for i := uint32(0); i < rows; i++ {
		mat[i] = make(data.Vector, cols)
		for j := uint32(0); j < cols; j++ {
			signB, err := readBytes(matReader)
			if err != nil {
				return err
			}
			negative := len(signB) > 0 && signB[0] == 1
			b, err := readBytes(matReader)
			if err != nil {
				return err
			}
			val := new(big.Int).SetBytes(b)
			if negative {
				val.Neg(val)
			}
			mat[i][j] = val
		}
	}
	msp.Mat = mat
	msp.P = bn256.Order

	var numAttribs uint32
	if err := binary.Read(buf, binary.BigEndian, &numAttribs); err != nil {
		return fmt.Errorf("failed to read num attribs: %w", err)
	}
	msp.RowToAttrib = make([]string, numAttribs)
	for i := uint32(0); i < numAttribs; i++ {
		attr, err := readString(buf)
		if err != nil {
			return err
		}
		msp.RowToAttrib[i] = attr
	}

	return nil
}

// ---------------------------------------------------------------------------
// JSON wrappers — encode binary as base64 for human‑readable interchange
// ---------------------------------------------------------------------------

func (uk *UserKey) MarshalJSON() ([]byte, error) {
	b, err := uk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return json.Marshal(base64.StdEncoding.EncodeToString(b))
}

func (uk *UserKey) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	return uk.UnmarshalBinary(b)
}

func (ct *Ciphertext) MarshalJSON() ([]byte, error) {
	b, err := ct.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return json.Marshal(base64.StdEncoding.EncodeToString(b))
}

func (ct *Ciphertext) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	return ct.UnmarshalBinary(b)
}

// MarshalBinary/UnmarshalBinary for GlobalParams. Global parameters are
// implicit (created via NewMAABE), so this is a stub. In a distributed
// setting, the group description would need serialization.
func (gp *GlobalParams) MarshalBinary() ([]byte, error) {
	return []byte{}, nil
}

func (gp *GlobalParams) UnmarshalBinary(_ []byte) error {
	gp.M = abe.NewMAABE()
	return nil
}
