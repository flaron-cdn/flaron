package corona

import (
	"context"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	wsSendOK    int32 = 0
	wsSendError int32 = 1
)

func registerWsOps(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerWsSend(b, cfg)
	registerWsCloseConn(b, cfg)
	registerWsConnID(b, cfg)
	registerWsEventType(b, cfg)
	registerWsEventData(b, cfg)
	registerWsCloseCode(b, cfg)
}

// ws_send(data_ptr, data_len) -> i32 (wsSendOK / wsSendError)
func registerWsSend(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || ic.WsSend == nil {
				stack[0] = api.EncodeI32(wsSendError)
				return
			}

			dataPtr, dataLen := decodePtrLen(stack)

			data, err := readFromGuest(mod, dataPtr, dataLen)
			if err != nil {
				cfg.Logger.Error("corona: ws_send read failed", "error", err)
				stack[0] = api.EncodeI32(wsSendError)
				return
			}

			if err := ic.WsSend(data); err != nil {
				cfg.Logger.Warn("corona: ws_send failed", "error", err)
				stack[0] = api.EncodeI32(wsSendError)
				return
			}
			stack[0] = api.EncodeI32(wsSendOK)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI32}).
		Export("ws_send")
}

// ws_close_conn(code: i32) — close WebSocket connection with status code
func registerWsCloseConn(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || ic.WsClose == nil {
				return
			}

			code := int(api.DecodeI32(stack[0]))
			if err := ic.WsClose(code); err != nil {
				cfg.Logger.Warn("corona: ws_close_conn failed", "code", code, "error", err)
			}
		}), []api.ValueType{api.ValueTypeI32}, []api.ValueType{}).
		Export("ws_close_conn")
}

// ws_conn_id() -> i64(ptr, len) — connection identifier string
func registerWsConnID(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || ic.WsConnID == "" {
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(ic.WsConnID), "ws_conn_id")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("ws_conn_id")
}

// ws_event_type() -> i64(ptr, len) — "open", "message", or "close"
func registerWsEventType(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || ic.WsEventType == "" {
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(ic.WsEventType), "ws_event_type")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("ws_event_type")
}

// ws_event_data() -> i64(ptr, len) — message payload for ws_message events
func registerWsEventData(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || len(ic.WsEventData) == 0 {
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, ic.WsEventData, "ws_event_data")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("ws_event_data")
}

// ws_close_code() -> i32 — WebSocket close status code (set for ws_close events)
func registerWsCloseCode(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}
			stack[0] = api.EncodeI32(int32(ic.WsCloseCode))
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI32}).
		Export("ws_close_code")
}
