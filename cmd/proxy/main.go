package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"connect-jwt-proxy/internal/admin"
	"connect-jwt-proxy/internal/proxy"
	"connect-jwt-proxy/internal/storage"
)

func main() {
	proxyAddr := os.Getenv("PROXY_ADDR")
	if proxyAddr == "" {
		proxyAddr = ":8080"
	}

	adminAddr := os.Getenv("ADMIN_ADDR")
	if adminAddr == "" {
		adminAddr = "127.0.0.1:8081"
	}

	var store storage.Store
	var err error
	switch os.Getenv("STORE_BACKEND") {
	case "dynamodb":
		table := os.Getenv("DYNAMODB_TABLE")
		if table == "" {
			table = "jwt-proxy-tokens"
		}
		store, err = storage.NewDynamo(context.Background(), table)
	default: // "bolt" or ""
		path := os.Getenv("DB_PATH")
		if path == "" {
			path = "proxy.db"
		}
		store, err = storage.NewBolt(path)
	}
	if err != nil {
		log.Fatalf("failed to open storage: %v", err)
	}

	secret, err := store.GetOrCreateSecret()
	if err != nil {
		log.Fatalf("failed to load JWT secret: %v", err)
	}

	adminPass, created, err := store.GetOrCreateAdminPassword()
	if err != nil {
		log.Fatalf("failed to load admin password: %v", err)
	}
	if created {
		// Write directly to stderr, bypassing any log handler that might ship
		// output to a centralized logging system.
		fmt.Fprintf(os.Stderr, "ADMIN PASSWORD (one-time, save securely): %s\n", adminPass)
	}

	// Admin UI runs only on localhost.
	adminServer := admin.New(store, secret, adminPass, adminAddr)
	go func() {
		if err := adminServer.Start(); err != nil {
			log.Fatalf("admin server error: %v", err)
		}
	}()

	proxyServer := proxy.New(store, secret, proxyAddr)
	if err := proxyServer.Start(); err != nil {
		log.Fatalf("proxy server error: %v", err)
	}
}
