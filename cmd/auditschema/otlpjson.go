package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"go.opentelemetry.io/otel/attribute"
)

// record is one decoded LogRecord: the parts the schema checks.
type record struct {
	eventName string
	attrs     []attribute.KeyValue
	// scopeName is the instrumentation scope of the request's scopeLogs the
	// record came from; empty for a bare record or an array.
	scopeName string
}

// The OTLP/JSON shapes (opentelemetry-proto, JSON encoding: lowerCamelCase
// field names, int64 as a decimal string or a number, bytes as base64).
type jsonRequest struct {
	ResourceLogs []struct {
		ScopeLogs []struct {
			Scope struct {
				Name string `json:"name"`
			} `json:"scope"`
			LogRecords []jsonLogRecord `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

type jsonLogRecord struct {
	EventName  string         `json:"eventName"`
	Attributes []jsonKeyValue `json:"attributes"`
}

type jsonKeyValue struct {
	Key   string       `json:"key"`
	Value jsonAnyValue `json:"value"`
}

type jsonAnyValue struct {
	StringValue *string         `json:"stringValue"`
	BoolValue   *bool           `json:"boolValue"`
	IntValue    json.RawMessage `json:"intValue"`
	DoubleValue *float64        `json:"doubleValue"`
	BytesValue  *string         `json:"bytesValue"`
	ArrayValue  *struct {
		Values []jsonAnyValue `json:"values"`
	} `json:"arrayValue"`
	KvlistValue *struct {
		Values []jsonKeyValue `json:"values"`
	} `json:"kvlistValue"`
}

// decodeRecords reads an ExportLogsServiceRequest, one LogRecord, or a JSON
// array of LogRecords.
//
// Its errors name a position, a field or an attribute key, and a reason:
// never a value from the input, which is identity-bearing audit data.
// encoding/json's and strconv's own errors quote input, so none is passed
// through.
func decodeRecords(r io.Reader) ([]record, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	var lrs []jsonLogRecord
	var scopes []string // the scope of each of lrs, when the input names them
	switch {
	case len(raw) > 0 && raw[0] == '[':
		if err := json.Unmarshal(raw, &lrs); err != nil {
			return nil, jsonError(err)
		}
	default:
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(raw, &probe); err != nil {
			return nil, jsonError(err)
		}
		if _, ok := probe["resourceLogs"]; ok {
			var req jsonRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, jsonError(err)
			}
			for _, rl := range req.ResourceLogs {
				for _, sl := range rl.ScopeLogs {
					lrs = append(lrs, sl.LogRecords...)
					for range sl.LogRecords {
						scopes = append(scopes, sl.Scope.Name)
					}
				}
			}
		} else {
			var lr jsonLogRecord
			if err := json.Unmarshal(raw, &lr); err != nil {
				return nil, jsonError(err)
			}
			lrs = append(lrs, lr)
		}
	}
	out := make([]record, 0, len(lrs))
	for i, lr := range lrs {
		attrs := make([]attribute.KeyValue, 0, len(lr.Attributes))
		for _, kv := range lr.Attributes {
			v, err := kv.Value.value()
			if err != nil {
				return nil, fmt.Errorf("record %d, attribute %s: %w", i, kv.Key, err)
			}
			attrs = append(attrs, attribute.KeyValue{Key: attribute.Key(kv.Key), Value: v})
		}
		var scope string
		if i < len(scopes) {
			scope = scopes[i]
		}
		out = append(out, record{eventName: lr.EventName, attrs: attrs, scopeName: scope})
	}
	return out, nil
}

// value converts an OTLP AnyValue to an attribute value of the same kind.
func (a jsonAnyValue) value() (attribute.Value, error) {
	switch {
	case a.StringValue != nil:
		return attribute.StringValue(*a.StringValue), nil
	case a.BoolValue != nil:
		return attribute.BoolValue(*a.BoolValue), nil
	case len(a.IntValue) > 0:
		s := string(bytes.Trim(a.IntValue, `"`))
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return attribute.Value{}, errors.New("intValue is not a decimal int64")
		}
		return attribute.Int64Value(n), nil
	case a.DoubleValue != nil:
		return attribute.Float64Value(*a.DoubleValue), nil
	case a.BytesValue != nil:
		b, err := base64.StdEncoding.DecodeString(*a.BytesValue)
		if err != nil {
			return attribute.Value{}, errors.New("bytesValue is not base64")
		}
		return attribute.ByteSliceValue(b), nil
	case a.ArrayValue != nil:
		vs := make([]attribute.Value, len(a.ArrayValue.Values))
		for i, e := range a.ArrayValue.Values {
			v, err := e.value()
			if err != nil {
				return attribute.Value{}, err
			}
			vs[i] = v
		}
		return attribute.SliceValue(vs...), nil
	case a.KvlistValue != nil:
		kvs := make([]attribute.KeyValue, len(a.KvlistValue.Values))
		for i, kv := range a.KvlistValue.Values {
			v, err := kv.Value.value()
			if err != nil {
				return attribute.Value{}, err
			}
			kvs[i] = attribute.KeyValue{Key: attribute.Key(kv.Key), Value: v}
		}
		return attribute.MapValue(kvs...), nil
	}
	return attribute.Value{}, nil // an empty AnyValue
}

// jsonError reduces an encoding/json error to where it is and what is wrong.
// A SyntaxError's text quotes the offending input character, and an
// UnmarshalTypeError's Value holds a number's literal, so neither is passed
// through: only the byte offset, the field path and the Go type are.
func jsonError(err error) error {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Errorf("not valid JSON at byte %d", syn.Offset)
	case errors.As(err, &typ):
		return fmt.Errorf("not OTLP/JSON: field %q does not hold a %s (byte %d)", typ.Field, typ.Type, typ.Offset)
	}
	return errors.New("not OTLP/JSON")
}
