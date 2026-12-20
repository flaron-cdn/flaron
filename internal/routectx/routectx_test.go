package routectx

import (
	"context"
	"net/http/httptest"
	"testing"
)

func TestFromContextEmpty(t *testing.T) {
	if got := FromContext(context.Background()); got != nil {
		t.Errorf("FromContext on empty ctx = %v, want nil", got)
	}
	if got := FromContext(nil); got != nil { //nolint:staticcheck // intentionally testing nil context
		t.Errorf("FromContext(nil) = %v, want nil", got)
	}
}

func TestFromRequestEmpty(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if got := FromRequest(r); got != nil {
		t.Errorf("FromRequest on bare request = %v, want nil", got)
	}
	if got := FromRequest(nil); got != nil {
		t.Errorf("FromRequest(nil) = %v, want nil", got)
	}
}

func TestWithDirectiveRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   *Directive
	}{
		{"origin default", &Directive{HasOrigin: true}},
		{"origin named", &Directive{HasOrigin: true, OriginName: "api"}},
		{"forced flare", &Directive{ForcedFlareName: "hello"}},
		{"nebula path", &Directive{NebulaPath: "/index.html"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithDirective(context.Background(), tc.in)
			got := FromContext(ctx)
			if got != tc.in {
				t.Fatalf("FromContext = %+v, want %+v", got, tc.in)
			}
			r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
			if got := FromRequest(r); got != tc.in {
				t.Errorf("FromRequest = %+v, want %+v", got, tc.in)
			}
		})
	}
}

func TestWithDirectiveNil(t *testing.T) {
	parent := context.Background()
	ctx := WithDirective(parent, nil)
	if ctx != parent {
		t.Errorf("WithDirective(ctx, nil) returned a new context; want parent unchanged")
	}
}
