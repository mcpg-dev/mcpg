use crate::protocol::v_2026_07_28::dispatch::tasks::task_record_to_wire_task;
use crate::protocol::v_2026_07_28::extensions::tasks::wire::TaskStatusNotification;

/// The SEP-2663 `notifications/tasks` notification for `record`: the bare
/// method with the full task state, identical to what `tasks/get` returns
/// at that moment — the terminal `result` / `error` and the outstanding
/// `inputRequests` included. A `subscriptions/listen` subscriber that
/// names the tasks target receives it.
pub(crate) fn task_status_notification(
    record: &crate::runtime::task_store::TaskRecord,
) -> TaskStatusNotification {
    TaskStatusNotification::new(task_record_to_wire_task(record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::task_store::{TaskRecord, TerminalEnvelope};

    fn record(
        status: crate::protocol::TaskStatus,
        terminal_envelope: Option<TerminalEnvelope>,
    ) -> TaskRecord {
        TaskRecord {
            task: crate::protocol::Task {
                task_id: "t-1".to_owned(),
                status,
                status_message: Some("status".to_owned()),
                created_at: "2026-07-28T00:00:00Z".to_owned(),
                last_updated_at: "2026-07-28T00:00:01Z".to_owned(),
                ttl: Some(60_000),
                poll_interval: Some(500),
            },
            session_id: "owner".to_owned(),
            original_request_id: serde_json::json!(1),
            tool_name: "tool".to_owned(),
            created_at_utc: chrono::Utc::now(),
            terminal_envelope,
            request_state: None,
            input_requests: None,
            input_responses: None,
        }
    }

    #[test]
    fn the_status_ping_is_notifications_tasks_with_the_flat_task() {
        let value = serde_json::to_value(task_status_notification(&record(
            crate::protocol::TaskStatus::Working,
            None,
        )))
        .unwrap();
        assert_eq!(value["method"], "notifications/tasks");
        assert_eq!(value["params"]["taskId"], "t-1");
        assert_eq!(value["params"]["status"], "working");
        assert_eq!(value["params"]["ttlMs"], 60_000);
        assert_eq!(value["params"]["pollIntervalMs"], 500);
        assert!(value["params"].get("_meta").is_none());
        assert!(value["params"].get("result").is_none());
    }

    #[test]
    fn a_completed_task_notification_carries_the_result() {
        let result = serde_json::json!({
            "content": [{ "type": "text", "text": "boom" }],
            "isError": true
        });
        let value = serde_json::to_value(task_status_notification(&record(
            crate::protocol::TaskStatus::Completed,
            Some(TerminalEnvelope::success(
                crate::runtime::FinalResult::for_test(result.clone()),
            )),
        )))
        .unwrap();
        assert_eq!(value["params"]["status"], "completed");
        assert_eq!(value["params"]["result"], result);
        assert!(value["params"].get("error").is_none());
    }

    #[test]
    fn a_failed_task_notification_carries_the_error() {
        let value = serde_json::to_value(task_status_notification(&record(
            crate::protocol::TaskStatus::Failed,
            Some(TerminalEnvelope::error(crate::protocol::JsonRpcErrorBody {
                code: -32603,
                message: "internal".to_owned(),
                data: None,
            })),
        )))
        .unwrap();
        assert_eq!(value["params"]["status"], "failed");
        assert_eq!(value["params"]["error"]["code"], -32603);
        assert!(value["params"].get("result").is_none());
    }
}
