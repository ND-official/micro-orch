package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// DB wraps separate write and read SQLite connection pools configured for
// ultra-low RAM usage and zero SQLITE_BUSY contention under WAL mode.
type DB struct {
	write *sql.DB
	read  *sql.DB
	path  string
}

// Open initializes the SQLite database at path with WAL mode, 2 MB cache cap,
// strict foreign keys, and separate write (1 conn) and read (4 conns) pools.
func Open(path string) (*DB, error) {
	if path == "" {
		return nil, errors.New("db: database path is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("db: resolve path: %w", err)
	}

	writeDSN := buildDSN(absPath, false)
	writeDB, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return nil, fmt.Errorf("db: open write pool: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)

	if err := writeDB.PingContext(context.Background()); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("db: ping write pool: %w", err)
	}

	readDSN := buildDSN(absPath, true)
	readDB, err := sql.Open("sqlite", readDSN)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("db: open read pool: %w", err)
	}
	readDB.SetMaxOpenConns(4)
	readDB.SetMaxIdleConns(2)
	readDB.SetConnMaxLifetime(0)

	if err := readDB.PingContext(context.Background()); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("db: ping read pool: %w", err)
	}

	return &DB{
		write: writeDB,
		read:  readDB,
		path:  absPath,
	}, nil
}

// buildDSN builds a modernc.org/sqlite-compatible URI DSN using _pragma=name(val).
func buildDSN(absPath string, readOnly bool) string {
	// Use URL-escaped path segments while preserving slashes.
	u := &url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(absPath),
	}
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "cache_size(-2000)")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Add("_pragma", "trusted_schema(OFF)")
	q.Add("_pragma", "mmap_size(0)")
	if readOnly {
		q.Add("_pragma", "query_only(ON)")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Write returns the serialized single-connection write pool.
func (d *DB) Write() *sql.DB {
	return d.write
}

// Read returns the concurrent read-only connection pool.
func (d *DB) Read() *sql.DB {
	return d.read
}

// Path returns the absolute path to the SQLite database file.
func (d *DB) Path() string {
	return d.path
}

// Close cleanly closes both read and write pools.
func (d *DB) Close() error {
	var errs []error
	if d.read != nil {
		if err := d.read.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close read pool: %w", err))
		}
	}
	if d.write != nil {
		if err := d.write.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close write pool: %w", err))
		}
	}
	return errors.Join(errs...)
}
