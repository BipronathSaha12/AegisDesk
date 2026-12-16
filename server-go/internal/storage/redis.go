package storage

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RedisClient is a minimal, zero-dependency RESP2 client for distributed device bindings and rate limits.
type RedisClient struct {
	addr string
	mu   sync.Mutex
	conn net.Conn
	br   *bufio.Reader
}

func NewRedisClient(addr string) (*RedisClient, error) {
	c := &RedisClient{addr: addr}
	if err := c.Ping(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *RedisClient) ensureConn() error {
	if c.conn != nil {
		return nil
	}
	conn, err := net.DialTimeout("tcp", c.addr, 2*time.Second)
	if err != nil {
		return err
	}
	c.conn = conn
	c.br = bufio.NewReader(conn)
	return nil
}

func (c *RedisClient) resetConn() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.br = nil
	}
}

func (c *RedisClient) cmd(args ...string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureConn(); err != nil {
		return "", err
	}
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("*%d\r\n", len(args)))
	for _, a := range args {
		sb.WriteString(fmt.Sprintf("$%d\r\n%s\r\n", len(a), a))
	}
	if _, err := c.conn.Write([]byte(sb.String())); err != nil {
		c.resetConn()
		return "", err
	}
	resp, err := c.readReply()
	if err != nil {
		c.resetConn()
		return "", err
	}
	return resp, nil
}

func (c *RedisClient) readReply() (string, error) {
	line, err := c.br.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return "", errors.New("empty redis reply")
	}
	switch line[0] {
	case '+', ':':
		return line[1:], nil
	case '-':
		return "", errors.New(line[1:])
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return "", err
		}
		if n < 0 {
			return "", ErrNotFound
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(c.br, buf); err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	default:
		return line, nil
	}
}

var ErrNotFound = errors.New("redis key not found")

func (c *RedisClient) Ping() error {
	_, err := c.cmd("PING")
	return err
}

func (c *RedisClient) Get(key string) (string, error) {
	return c.cmd("GET", key)
}

func (c *RedisClient) SetEX(key, val string, ttl time.Duration) error {
	secs := int64(ttl.Seconds())
	if secs < 1 {
		secs = 1
	}
	_, err := c.cmd("SET", key, val, "EX", strconv.FormatInt(secs, 10))
	return err
}

func (c *RedisClient) IncrWithTTL(key string, ttl time.Duration) (int64, error) {
	val, err := c.cmd("INCR", key)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return 0, err
	}
	if n == 1 {
		secs := int64(ttl.Seconds())
		if secs < 1 {
			secs = 1
		}
		_, _ = c.cmd("EXPIRE", key, strconv.FormatInt(secs, 10))
	}
	return n, nil
}

func (c *RedisClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetConn()
}
