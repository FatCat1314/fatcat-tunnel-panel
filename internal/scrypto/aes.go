// Package scrypto：AES-256-GCM，与原版 gost 节点二进制双向兼容
// 密钥 = SHA-256(secret)；密文 = Base64( nonce[12] || ciphertext+tag )
package scrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

type AES struct {
	gcm cipher.AEAD
}

func New(secret string) (*AES, error) {
	if secret == "" {
		return nil, errors.New("secret 为空")
	}
	key := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &AES{gcm: gcm}, nil
}

// Encrypt 返回 base64(nonce || ciphertext+tag)
func (a *AES) Encrypt(plain []byte) (string, error) {
	nonce := make([]byte, a.gcm.NonceSize()) // 12
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := a.gcm.Seal(nonce, nonce, plain, nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func (a *AES) Decrypt(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	ns := a.gcm.NonceSize()
	if len(raw) < ns+a.gcm.Overhead() {
		return nil, fmt.Errorf("密文长度不足")
	}
	return a.gcm.Open(nil, raw[:ns], raw[ns:], nil)
}

// Wrap 按协议信封包装加密消息
func (a *AES) Wrap(payload []byte, ts int64) ([]byte, error) {
	data, err := a.Encrypt(payload)
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf(`{"encrypted":true,"data":%q,"timestamp":%d}`, data, ts)), nil
}

// Unwrap 尝试解包加密信封；若不是加密信封返回原文与 false
func (a *AES) Unwrap(payload []byte) (plain []byte, encrypted bool) {
	var probe struct {
		Encrypted bool   `json:"encrypted"`
		Data      string `json:"data"`
	}
	if err := jsonUnmarshal(payload, &probe); err != nil || !probe.Encrypted || probe.Data == "" {
		return payload, false
	}
	plain, err := a.Decrypt(probe.Data)
	if err != nil {
		return nil, true
	}
	return plain, true
}
