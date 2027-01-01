// Copyright (c) 2027 The Jaeger Authors.
// SPDX-License-Identifier: Apache-2.0

package sanitizer

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

func TestUTF8Sanitizer_SpanLinksAttributes(t *testing.T) {
	traces := ptrace.NewTraces()
	span := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("root")
	link := span.Links().AppendEmpty()
	link.Attributes().PutStr("bad_val", invalidUTF8())
	link.Attributes().PutStr(invalidUTF8(), "v")

	sanitized := NewUTF8Sanitizer()(traces)
	gotAttrs := sanitized.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Links().At(0).Attributes()

	badVal, ok := gotAttrs.Get("bad_val")
	require.True(t, ok)
	require.Equal(t, pcommon.ValueTypeBytes, badVal.Type(), "invalid UTF-8 link attribute value should be converted to bytes")

	_, invalidKeyStillPresent := gotAttrs.Get(invalidUTF8())
	require.False(t, invalidKeyStillPresent, "invalid UTF-8 link attribute key should be replaced")
}
