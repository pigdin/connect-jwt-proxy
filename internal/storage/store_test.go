package storage_test

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"connect-jwt-proxy/internal/storage"
)

// testStore runs a full behavioural suite against any Store implementation.
// It assumes the store is empty when called.
func testStore(t *testing.T, s storage.Store) {
	t.Helper()

	t.Run("GetOrCreateSecret", func(t *testing.T) {
		secret1, err := s.GetOrCreateSecret()
		if err != nil {
			t.Fatalf("GetOrCreateSecret: %v", err)
		}
		if len(secret1) != 32 {
			t.Errorf("secret length = %d, want 32", len(secret1))
		}
		secret2, err := s.GetOrCreateSecret()
		if err != nil {
			t.Fatalf("GetOrCreateSecret (second call): %v", err)
		}
		if !bytes.Equal(secret1, secret2) {
			t.Error("second call returned a different secret")
		}
	})

	t.Run("GetOrCreateAdminPassword", func(t *testing.T) {
		pass1, created1, err := s.GetOrCreateAdminPassword()
		if err != nil {
			t.Fatalf("GetOrCreateAdminPassword: %v", err)
		}
		if len(pass1) != 32 {
			t.Errorf("password length = %d, want 32", len(pass1))
		}
		if !created1 {
			t.Error("first call: created should be true")
		}
		pass2, created2, err := s.GetOrCreateAdminPassword()
		if err != nil {
			t.Fatalf("GetOrCreateAdminPassword (second call): %v", err)
		}
		if pass1 != pass2 {
			t.Error("second call returned a different password")
		}
		if created2 {
			t.Error("second call: created should be false")
		}
	})

	exp := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	tok1 := &storage.Token{
		ID:        "tok1",
		Name:      "first",
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		ExpiresAt: &exp,
		Patterns:  []string{"*.example.com", "api.other.com:443"},
	}
	// tok2 is older so tok1 sorts first in a descending list.
	tok2 := &storage.Token{
		ID:        "tok2",
		Name:      "second",
		CreatedAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Second),
	}

	t.Run("CreateToken", func(t *testing.T) {
		if err := s.CreateToken(tok1); err != nil {
			t.Fatalf("CreateToken(tok1): %v", err)
		}
		if err := s.CreateToken(tok2); err != nil {
			t.Fatalf("CreateToken(tok2): %v", err)
		}
	})

	t.Run("GetToken_found", func(t *testing.T) {
		got, err := s.GetToken("tok1")
		if err != nil {
			t.Fatalf("GetToken: %v", err)
		}
		if got == nil {
			t.Fatal("expected token, got nil")
		}
		if got.Name != tok1.Name {
			t.Errorf("Name = %q, want %q", got.Name, tok1.Name)
		}
		if got.Revoked {
			t.Error("token should not be revoked")
		}
		if got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
			t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, exp)
		}
		if len(got.Patterns) != 2 || got.Patterns[0] != "*.example.com" {
			t.Errorf("Patterns = %v", got.Patterns)
		}
	})

	t.Run("GetToken_missing", func(t *testing.T) {
		got, err := s.GetToken("nonexistent")
		if err != nil {
			t.Fatalf("GetToken(nonexistent): %v", err)
		}
		if got != nil {
			t.Errorf("expected nil for missing token, got %+v", got)
		}
	})

	t.Run("ListTokens_order", func(t *testing.T) {
		list, err := s.ListTokens()
		if err != nil {
			t.Fatalf("ListTokens: %v", err)
		}
		if len(list) != 2 {
			t.Fatalf("expected 2 tokens, got %d", len(list))
		}
		// tok1 has the more recent CreatedAt, so it must come first.
		if list[0].ID != "tok1" {
			t.Errorf("list[0].ID = %q, want tok1 (newest first)", list[0].ID)
		}
		if list[1].ID != "tok2" {
			t.Errorf("list[1].ID = %q, want tok2", list[1].ID)
		}
	})

	t.Run("RevokeToken", func(t *testing.T) {
		if err := s.RevokeToken("tok1"); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
		got, err := s.GetToken("tok1")
		if err != nil {
			t.Fatalf("GetToken after revoke: %v", err)
		}
		if got == nil {
			t.Fatal("token disappeared after revoke")
		}
		if !got.Revoked {
			t.Error("Revoked should be true")
		}
	})

	t.Run("DeleteToken", func(t *testing.T) {
		if err := s.DeleteToken("tok1"); err != nil {
			t.Fatalf("DeleteToken: %v", err)
		}
		got, err := s.GetToken("tok1")
		if err != nil {
			t.Fatalf("GetToken after delete: %v", err)
		}
		if got != nil {
			t.Error("expected nil after delete")
		}
		list, err := s.ListTokens()
		if err != nil {
			t.Fatalf("ListTokens after delete: %v", err)
		}
		if len(list) != 1 || list[0].ID != "tok2" {
			t.Errorf("expected only tok2 after delete, got %v", list)
		}
	})
}

// ----- BoltDB ---------------------------------------------------------------

func TestBolt(t *testing.T) {
	store, err := storage.NewBolt(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("NewBolt: %v", err)
	}
	testStore(t, store)
}

// ----- DynamoDB -------------------------------------------------------------

// TestDynamo requires AWS_ENDPOINT_URL to be set (pointing at DynamoDB Local).
// The Makefile's test-dynamo target satisfies this automatically.
func TestDynamo(t *testing.T) {
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	if endpoint == "" {
		t.Skip("AWS_ENDPOINT_URL not set — skipping DynamoDB backend test (run via 'make test-dynamo')")
	}

	ctx := context.Background()
	const table = "jwt-proxy-test-tokens"

	// Build a client using the same env-driven config that NewDynamo uses.
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatalf("load aws config: %v", err)
	}
	client := dynamodb.NewFromConfig(cfg)

	// Create the test table.
	_, err = client.CreateTable(ctx, &dynamodb.CreateTableInput{
		TableName: aws.String(table),
		AttributeDefinitions: []types.AttributeDefinition{
			{AttributeName: aws.String("id"), AttributeType: types.ScalarAttributeTypeS},
		},
		KeySchema: []types.KeySchemaElement{
			{AttributeName: aws.String("id"), KeyType: types.KeyTypeHash},
		},
		BillingMode: types.BillingModePayPerRequest,
	})
	if err != nil {
		t.Fatalf("CreateTable: %v", err)
	}
	t.Cleanup(func() {
		_, _ = client.DeleteTable(ctx, &dynamodb.DeleteTableInput{
			TableName: aws.String(table),
		})
	})

	// Wait up to 30 s for the table to become ACTIVE.
	waiter := dynamodb.NewTableExistsWaiter(client)
	if err := waiter.Wait(ctx, &dynamodb.DescribeTableInput{
		TableName: aws.String(table),
	}, 30*time.Second); err != nil {
		t.Fatalf("table did not become active: %v", err)
	}

	store, err := storage.NewDynamo(ctx, table)
	if err != nil {
		t.Fatalf("NewDynamo: %v", err)
	}
	testStore(t, store)
}
