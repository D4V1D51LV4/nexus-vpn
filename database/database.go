// Package database abre o banco (PostgreSQL ou SQLite) e aplica as migrações.
package database

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // driver "pgx"
	_ "modernc.org/sqlite"             // driver "sqlite" (Go puro)
)

//go:embed migrations/*.sql
var migrations embed.FS

// Open aceita "postgres://..." ou "sqlite:caminho/arquivo.db" (":memory:" para testes).
func Open(dsn string) (*sql.DB, string, error) {
	var db *sql.DB
	var err error
	var dialect string
	switch {
	case strings.HasPrefix(dsn, "postgres://"), strings.HasPrefix(dsn, "postgresql://"):
		dialect = "postgres"
		db, err = sql.Open("pgx", dsn)
		if err == nil {
			db.SetMaxOpenConns(20)
			db.SetConnMaxIdleTime(5 * time.Minute)
		}
	case strings.HasPrefix(dsn, "sqlite:"):
		dialect = "sqlite"
		path := strings.TrimPrefix(dsn, "sqlite:")
		q := "?_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
		if path == ":memory:" {
			path = "file::memory:"
			q = "?_pragma=foreign_keys(1)"
		}
		db, err = sql.Open("sqlite", path+q)
		if err == nil {
			db.SetMaxOpenConns(1) // SQLite: um escritor; evita SQLITE_BUSY
		}
	default:
		return nil, "", fmt.Errorf("DSN não suportado (use postgres:// ou sqlite:)")
	}
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, "", fmt.Errorf("banco indisponível: %w", err)
	}
	if err := Migrate(ctx, db); err != nil {
		db.Close()
		return nil, "", err
	}
	return db, dialect, nil
}

// Migrate aplica, em ordem, as migrações ainda não registradas.
func Migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at BIGINT NOT NULL)`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		var x string
		err := db.QueryRowContext(ctx, `SELECT name FROM schema_migrations WHERE name = $1`, n).Scan(&x)
		if err == nil {
			continue
		}
		if err != sql.ErrNoRows {
			return err
		}
		body, _ := migrations.ReadFile(n)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, stmt := range strings.Split(stripComments(string(body)), ";") {
			if strings.TrimSpace(stmt) == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("migração %s: %w", n, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(name, applied_at) VALUES ($1, $2)`, n, time.Now().Unix()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func stripComments(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}
