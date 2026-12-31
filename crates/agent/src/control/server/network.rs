//! One read-only page. Durable reads use the control loop's existing store
//! deadline, wake-up and backpressure; no database work on this thread.

use syte_common::{NetworkPage, NetworkParams};

use super::*;

impl Client {
    pub(super) fn start_network(
        &mut self,
        id: RequestId,
        params: NetworkParams,
        ctx: &Ctx<'_>,
        now: Instant,
    ) {
        let Some(net) = ctx.network else {
            self.network_reply(id, Err(ErrorCode::Unavailable), ctx, now);
            return;
        };
        let result = match net.history(params, ctx.hub) {
            Ok(Some(pending)) => {
                self.mode = Mode::Network {
                    id,
                    pending,
                    until: now + ctx.limits.store_timeout,
                };
                return;
            }
            Ok(None) => net.snapshot(params, None).ok_or(ErrorCode::Unavailable),
            Err(code) => Err(code),
        };
        self.network_reply(id, result, ctx, now);
    }

    pub(super) fn step_network(&mut self, ctx: &Ctx<'_>, now: Instant) {
        let Mode::Network { id, pending, until } = &self.mode else {
            return;
        };
        let id = *id;
        let result = if ctx
            .network
            .is_none_or(|net| net.generation() != pending.generation)
        {
            Err(ErrorCode::Unavailable)
        } else if now >= *until {
            bump(&ctx.counters.store_timeouts);
            Err(ErrorCode::Busy)
        } else {
            match pending.answer.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => Err(ErrorCode::Unavailable),
                Ok(rows) => ctx
                    .network
                    .and_then(|net| net.snapshot(pending.params, Some((pending.generation, rows))))
                    .ok_or(ErrorCode::Unavailable),
            }
        };
        self.mode = Mode::Requests;
        self.network_reply(id, result, ctx, now);
    }

    fn network_reply(
        &mut self,
        id: RequestId,
        result: Result<(NetworkPage, Permit), ErrorCode>,
        ctx: &Ctx<'_>,
        now: Instant,
    ) {
        match result {
            Ok((page, permit)) if page.boot_id == ctx.status.boot_id => {
                bump(&ctx.counters.served);
                let reply = ResponseLine {
                    id: Some(id),
                    response: Response::Network(Box::new(page)),
                };
                match reply.encode() {
                    Ok(bytes) => self.push(Chunk::Network(bytes, permit), now),
                    Err(_) => self.internal(id, "cannot encode the network page", now),
                }
            }
            Err(ErrorCode::Busy) => self.respond(
                &error_line(id, ErrorCode::Busy, "network history busy"),
                now,
            ),
            _ => {
                bump(&ctx.counters.unavailable);
                self.respond(
                    &error_line(id, ErrorCode::Unavailable, "network evidence unavailable"),
                    now,
                );
            }
        }
    }
}
