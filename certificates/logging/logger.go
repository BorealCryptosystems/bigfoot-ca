package logging

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"strings"

	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

// defaultTraceIdHeader is the default header used as a trace id.
const defaultTraceIDHeader = "X-Smallstep-Id"

// ErrorKey defines the key used to log errors.
var ErrorKey = logrus.ErrorKey

// Logger is an alias of logrus.Logger.
type Logger struct {
	*logrus.Logger
	name        string
	traceHeader string
	auditOTT    bool
}

// loggerConfig represents the configuration options for the logger.
type loggerConfig struct {
	Format      string `json:"format"`
	TraceHeader string `json:"traceHeader"`
}

// New initializes the logger with the given options.
func New(name string, raw json.RawMessage) (*Logger, error) {
	var config loggerConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, errors.Wrap(err, "error unmarshalling logging attribute")
	}

	var formatter logrus.Formatter
	var auditOTT bool
	switch strings.ToLower(config.Format) {
	case "", "text", "audit-txt":
		_, noColor := os.LookupEnv("NO_COLOR")
		// With EnvironmentOverrideColors set, logrus looks at CLICOLOR and
		// CLICOLOR_FORCE
		formatter = &logrus.TextFormatter{
			DisableColors:             noColor,
			EnvironmentOverrideColors: true,
		}
		auditOTT = strings.EqualFold(config.Format, "audit-txt")
	case "json", "audit-json":
		formatter = new(logrus.JSONFormatter)
		auditOTT = strings.EqualFold(config.Format, "audit-json")
	case "common":
		formatter = new(CommonLogFormat)
	default:
		return nil, errors.Errorf("unsupported logger.format '%s'", config.Format)
	}
	if !auditOTT && strings.ToLower(config.Format) != "common" {
		formatter = withoutOTTFormatter{formatter}
	}

	logger := &Logger{
		Logger:      logrus.New(),
		name:        name,
		traceHeader: config.TraceHeader,
		auditOTT:    auditOTT,
	}
	if formatter != nil {
		logger.Formatter = formatter
	}
	return logger, nil
}

// withoutOTTFormatter keeps the ordinary output free of tokens even when a
// caller logs an ott field outside the HTTP middleware.
type withoutOTTFormatter struct {
	logrus.Formatter
}

func (f withoutOTTFormatter) Format(entry *logrus.Entry) ([]byte, error) {
	if _, ok := entry.Data["ott"]; !ok {
		return f.Formatter.Format(entry)
	}
	filtered := *entry
	filtered.Data = maps.Clone(entry.Data)
	delete(filtered.Data, "ott")
	return f.Formatter.Format(&filtered)
}

// GetImpl returns the real implementation of the logger.
func (l *Logger) GetImpl() *logrus.Logger {
	return l.Logger
}

// GetTraceHeader returns the trace header configured
func (l *Logger) GetTraceHeader() string {
	if l.traceHeader == "" {
		return defaultTraceIDHeader
	}
	return l.traceHeader
}

// Middleware returns the logger middleware that will trace the request of the
// given handler.
func (l *Logger) Middleware(next http.Handler) http.Handler {
	return NewLoggerHandler(l.name, l, next)
}
