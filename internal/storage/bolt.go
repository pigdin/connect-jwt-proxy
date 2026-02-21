package storage

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	bolt "go.etcd.io/bbolt"
)

var tokensBucket = []byte("tokens")
var configBucket = []byte("config")

var secretKey = []byte("jwt_secret")
var adminPasswordKey = []byte("admin_password")

type boltStore struct {
	db *bolt.DB
}

func NewBolt(path string) (Store, error) {
	db, err := bolt.Open(path, 0600, nil)
	if err != nil {
		return nil, fmt.Errorf("open bolt db: %w", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(tokensBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(configBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("create buckets: %w", err)
	}
	return &boltStore{db: db}, nil
}

func (s *boltStore) GetOrCreateSecret() ([]byte, error) {
	var secret []byte
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(configBucket)
		if existing := b.Get(secretKey); existing != nil {
			secret = make([]byte, len(existing))
			copy(secret, existing)
			return nil
		}
		newSecret := make([]byte, 32)
		if _, err := rand.Read(newSecret); err != nil {
			return fmt.Errorf("generate secret: %w", err)
		}
		if err := b.Put(secretKey, newSecret); err != nil {
			return err
		}
		secret = newSecret
		return nil
	})
	return secret, err
}

func (s *boltStore) GetOrCreateAdminPassword() (string, bool, error) {
	var password string
	var created bool
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(configBucket)
		if existing := b.Get(adminPasswordKey); existing != nil {
			password = string(existing)
			return nil
		}
		newBytes := make([]byte, 16)
		if _, err := rand.Read(newBytes); err != nil {
			return fmt.Errorf("generate admin password: %w", err)
		}
		password = hex.EncodeToString(newBytes)
		created = true
		return b.Put(adminPasswordKey, []byte(password))
	})
	return password, created, err
}

func (s *boltStore) CreateToken(t *Token) error {
	data, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("marshal token: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(tokensBucket)
		if existing := b.Get([]byte(t.ID)); existing != nil {
			return fmt.Errorf("token already exists: %s", t.ID)
		}
		return b.Put([]byte(t.ID), data)
	})
}

func (s *boltStore) GetToken(id string) (*Token, error) {
	var t *Token
	err := s.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(tokensBucket).Get([]byte(id))
		if data == nil {
			return nil
		}
		t = &Token{}
		return json.Unmarshal(data, t)
	})
	return t, err
}

func (s *boltStore) ListTokens() ([]*Token, error) {
	var tokens []*Token
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(tokensBucket).ForEach(func(_, v []byte) error {
			t := &Token{}
			if err := json.Unmarshal(v, t); err != nil {
				return err
			}
			tokens = append(tokens, t)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(tokens, func(i, j int) bool {
		return tokens[i].CreatedAt.After(tokens[j].CreatedAt)
	})
	return tokens, nil
}

func (s *boltStore) RevokeToken(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(tokensBucket)
		data := b.Get([]byte(id))
		if data == nil {
			return fmt.Errorf("token not found: %s", id)
		}
		t := &Token{}
		if err := json.Unmarshal(data, t); err != nil {
			return err
		}
		t.Revoked = true
		updated, err := json.Marshal(t)
		if err != nil {
			return err
		}
		return b.Put([]byte(id), updated)
	})
}

func (s *boltStore) DeleteToken(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(tokensBucket).Delete([]byte(id))
	})
}
