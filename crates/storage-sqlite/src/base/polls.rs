//! Connection-level SQL access to the poll validation rules.

use cgka_traits::{
    MARMOT_APP_EVENT_KIND_POLL_RESPONSE, MarmotAppEvent, PollDefinition, parse_poll_response,
    validate_poll_response,
};
use rusqlite::{Connection, functions::FunctionFlags, types::ValueRef};

pub(crate) fn register_poll_functions(conn: &Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        "marmot_poll_selection",
        8,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| {
            let definition = ctx.get_or_create_aux(5, |value| {
                serde_json::from_slice::<PollDefinition>(value.as_str()?.as_bytes())
                    .map_err(|e| rusqlite::Error::UserFunctionError(Box::new(e)))
            })?;
            let tags = match ctx.get_raw(0) {
                ValueRef::Text(json) | ValueRef::Blob(json) => serde_json::from_slice(json).ok(),
                _ => None,
            };
            let event = MarmotAppEvent {
                tags: tags.unwrap_or_default(),
                created_at: ctx.get::<i64>(1)?.try_into().unwrap_or_default(),
                content: ctx.get(2)?,
                id: ctx.get(3)?,
                pubkey: ctx.get(4)?,
                kind: MARMOT_APP_EVENT_KIND_POLL_RESPONSE,
            };
            let Ok((target, selections)) = parse_poll_response(&event) else {
                return Ok(None::<String>);
            };
            if target != ctx.get::<String>(6)?
                || validate_poll_response(
                    &definition,
                    ctx.get::<i64>(7)?.try_into().unwrap_or_default(),
                    event.created_at,
                    &selections,
                )
                .is_err()
            {
                return Ok(None);
            }
            serde_json::to_string(&selections)
                .map(Some)
                .map_err(|e| rusqlite::Error::UserFunctionError(Box::new(e)))
        },
    )
}
