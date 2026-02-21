package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

const secretItemID = "_secret"

const adminPasswordItemID = "_admin_password"

type dynamoItem struct {
	ID        string   `dynamodbav:"id"`
	Name      string   `dynamodbav:"name"`
	CreatedAt string   `dynamodbav:"created_at"`
	ExpiresAt string   `dynamodbav:"expires_at,omitempty"`
	Revoked   bool     `dynamodbav:"revoked"`
	Patterns  []string `dynamodbav:"patterns"`
}

func tokenToItem(t *Token) dynamoItem {
	item := dynamoItem{
		ID:        t.ID,
		Name:      t.Name,
		CreatedAt: t.CreatedAt.UTC().Format(time.RFC3339),
		Revoked:   t.Revoked,
		Patterns:  t.Patterns,
	}
	if t.ExpiresAt != nil {
		item.ExpiresAt = t.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return item
}

func itemToToken(item dynamoItem) (*Token, error) {
	createdAt, err := time.Parse(time.RFC3339, item.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parse created_at: %w", err)
	}
	t := &Token{
		ID:        item.ID,
		Name:      item.Name,
		CreatedAt: createdAt,
		Revoked:   item.Revoked,
		Patterns:  item.Patterns,
	}
	if item.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, item.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse expires_at: %w", err)
		}
		t.ExpiresAt = &exp
	}
	return t, nil
}

type dynamoStore struct {
	client *dynamodb.Client
	table  string
}

func NewDynamo(ctx context.Context, table string) (Store, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}
	return &dynamoStore{
		client: dynamodb.NewFromConfig(cfg),
		table:  table,
	}, nil
}

func (s *dynamoStore) GetOrCreateSecret() ([]byte, error) {
	ctx := context.Background()

	getSecret := func() ([]byte, error) {
		out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
			TableName: aws.String(s.table),
			Key: map[string]types.AttributeValue{
				"id": &types.AttributeValueMemberS{Value: secretItemID},
			},
		})
		if err != nil {
			return nil, fmt.Errorf("get secret: %w", err)
		}
		if out.Item == nil {
			return nil, nil
		}
		v, ok := out.Item["value"].(*types.AttributeValueMemberS)
		if !ok {
			return nil, fmt.Errorf("secret item has unexpected value type")
		}
		return hex.DecodeString(v.Value)
	}

	secret, err := getSecret()
	if err != nil || secret != nil {
		return secret, err
	}

	newSecret := make([]byte, 32)
	if _, err := rand.Read(newSecret); err != nil {
		return nil, fmt.Errorf("generate secret: %w", err)
	}
	av, err := attributevalue.MarshalMap(map[string]string{
		"id":    secretItemID,
		"value": hex.EncodeToString(newSecret),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal secret: %w", err)
	}
	_, putErr := s.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           aws.String(s.table),
		Item:                av,
		ConditionExpression: aws.String("attribute_not_exists(id)"),
	})
	if putErr != nil {
		var ccf *types.ConditionalCheckFailedException
		if errors.As(putErr, &ccf) {
			// Another process wrote the secret concurrently; fetch and return it.
			return getSecret()
		}
		return nil, fmt.Errorf("put secret: %w", putErr)
	}
	return newSecret, nil
}

func (s *dynamoStore) GetOrCreateAdminPassword() (string, bool, error) {
	ctx := context.Background()

	getPassword := func() (string, error) {
		out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
			TableName: aws.String(s.table),
			Key: map[string]types.AttributeValue{
				"id": &types.AttributeValueMemberS{Value: adminPasswordItemID},
			},
		})
		if err != nil {
			return "", fmt.Errorf("get admin password: %w", err)
		}
		if out.Item == nil {
			return "", nil
		}
		v, ok := out.Item["value"].(*types.AttributeValueMemberS)
		if !ok {
			return "", fmt.Errorf("admin password item has unexpected value type")
		}
		return v.Value, nil
	}

	password, err := getPassword()
	if err != nil || password != "" {
		return password, false, err
	}

	newBytes := make([]byte, 16)
	if _, err := rand.Read(newBytes); err != nil {
		return "", false, fmt.Errorf("generate admin password: %w", err)
	}
	newPassword := hex.EncodeToString(newBytes)
	av, err := attributevalue.MarshalMap(map[string]string{
		"id":    adminPasswordItemID,
		"value": newPassword,
	})
	if err != nil {
		return "", false, fmt.Errorf("marshal admin password: %w", err)
	}
	_, putErr := s.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           aws.String(s.table),
		Item:                av,
		ConditionExpression: aws.String("attribute_not_exists(id)"),
	})
	if putErr != nil {
		var ccf *types.ConditionalCheckFailedException
		if errors.As(putErr, &ccf) {
			// Another process wrote the password concurrently; fetch and return it.
			password, err = getPassword()
			return password, false, err
		}
		return "", false, fmt.Errorf("put admin password: %w", putErr)
	}
	return newPassword, true, nil
}

func (s *dynamoStore) CreateToken(t *Token) error {
	item := tokenToItem(t)
	av, err := attributevalue.MarshalMap(item)
	if err != nil {
		return fmt.Errorf("marshal token: %w", err)
	}
	_, err = s.client.PutItem(context.Background(), &dynamodb.PutItemInput{
		TableName:           aws.String(s.table),
		Item:                av,
		ConditionExpression: aws.String("attribute_not_exists(id)"),
	})
	if err != nil {
		return fmt.Errorf("put item: %w", err)
	}
	return nil
}

func (s *dynamoStore) GetToken(id string) (*Token, error) {
	out, err := s.client.GetItem(context.Background(), &dynamodb.GetItemInput{
		TableName: aws.String(s.table),
		Key: map[string]types.AttributeValue{
			"id": &types.AttributeValueMemberS{Value: id},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("get item: %w", err)
	}
	if out.Item == nil {
		return nil, nil
	}
	var di dynamoItem
	if err := attributevalue.UnmarshalMap(out.Item, &di); err != nil {
		return nil, fmt.Errorf("unmarshal item: %w", err)
	}
	return itemToToken(di)
}

// maxListTokens caps the total number of tokens returned by ListTokens to
// prevent unbounded memory growth when the table contains many items.
const maxListTokens = 10_000

func (s *dynamoStore) ListTokens() ([]*Token, error) {
	var tokens []*Token
	var lastKey map[string]types.AttributeValue
	for {
		out, err := s.client.Scan(context.Background(), &dynamodb.ScanInput{
			TableName:                aws.String(s.table),
			ExclusiveStartKey:        lastKey,
			FilterExpression:         aws.String("NOT begins_with(#id, :prefix)"),
			ExpressionAttributeNames: map[string]string{"#id": "id"},
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":prefix": &types.AttributeValueMemberS{Value: "_"},
			},
			Limit: aws.Int32(100), // items evaluated per page (before filter)
		})
		if err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		for _, av := range out.Items {
			var di dynamoItem
			if err := attributevalue.UnmarshalMap(av, &di); err != nil {
				return nil, fmt.Errorf("unmarshal item: %w", err)
			}
			t, err := itemToToken(di)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, t)
		}
		if out.LastEvaluatedKey == nil || len(tokens) >= maxListTokens {
			break
		}
		lastKey = out.LastEvaluatedKey
	}
	sort.Slice(tokens, func(i, j int) bool {
		return tokens[i].CreatedAt.After(tokens[j].CreatedAt)
	})
	return tokens, nil
}

func (s *dynamoStore) RevokeToken(id string) error {
	_, err := s.client.UpdateItem(context.Background(), &dynamodb.UpdateItemInput{
		TableName: aws.String(s.table),
		Key: map[string]types.AttributeValue{
			"id": &types.AttributeValueMemberS{Value: id},
		},
		UpdateExpression:    aws.String("SET revoked = :t"),
		ConditionExpression: aws.String("attribute_exists(id)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":t": &types.AttributeValueMemberBOOL{Value: true},
		},
	})
	if err != nil {
		return fmt.Errorf("update item: %w", err)
	}
	return nil
}

func (s *dynamoStore) DeleteToken(id string) error {
	_, err := s.client.DeleteItem(context.Background(), &dynamodb.DeleteItemInput{
		TableName: aws.String(s.table),
		Key: map[string]types.AttributeValue{
			"id": &types.AttributeValueMemberS{Value: id},
		},
	})
	if err != nil {
		return fmt.Errorf("delete item: %w", err)
	}
	return nil
}
