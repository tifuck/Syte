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
            // An enabled startup policy without its worker is a failure, not
            // an empty result. A disabled run has no evidence to revoke.
            if let Some(requested) = ctx.status.config.network_without_worker()
                && let Some(mut page) =
                    Network::disabled_page(ctx.status.boot_id, params, &requested)
            {
                if let Some(alerts) = &ctx.status.alerts {
                    alerts.include_network_purge(&mut page.coverage.checks);
                }
                bump(&ctx.counters.served);
                self.respond(
                    &ResponseLine {
                        id: Some(id),
                        response: Response::Network(Box::new(page)),
                    },
                    now,
                );
            } else {
                self.network_reply(id, Err(ErrorCode::Unavailable), ctx, now);
            }
            return;
        };
        let generation = net.generation();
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
            Err(code) => {
                net.history_failed(
                    generation,
                    if code == ErrorCode::Busy {
                        "history_busy"
                    } else {
                        "history_unavailable"
                    },
                );
                Err(code)
            }
        };
        self.network_reply(id, result, ctx, now);
    }

    pub(super) fn step_network(&mut self, ctx: &Ctx<'_>, now: Instant) {
        let Mode::Network { id, pending, until } = &self.mode else {
            return;
        };
        let id = *id;
        let result = match ctx.network {
            None => Err(ErrorCode::Unavailable),
            Some(net) if net.generation() != pending.generation => Err(ErrorCode::Unavailable),
            Some(net) if now >= *until => {
                bump(&ctx.counters.store_timeouts);
                net.history_failed(pending.generation, "history_timeout");
                Err(ErrorCode::Busy)
            }
            Some(net) => match pending.answer.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    net.history_failed(pending.generation, "history_read_failed");
                    Err(ErrorCode::Unavailable)
                }
                Ok(rows) => net
                    .snapshot(pending.params, Some((pending.generation, rows)))
                    .ok_or_else(|| {
                        net.history_failed(pending.generation, "history_read_failed");
                        ErrorCode::Unavailable
                    }),
            },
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
            Ok((mut page, permit)) if page.boot_id == ctx.status.boot_id => {
                if let Some(alerts) = &ctx.status.alerts {
                    alerts.include_network_purge(&mut page.coverage.checks);
                }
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
