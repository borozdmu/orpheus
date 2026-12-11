-- +goose Up
-- +goose StatementBegin
CREATE FUNCTION require_scheduled_occurrence_writer() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF current_setting('orpheus.scheduled_occurrence_session', true) IS DISTINCT FROM NEW.session_id::text
       AND EXISTS (SELECT 1 FROM scheduled_occurrence_admissions WHERE session_id = NEW.session_id) THEN
        RAISE EXCEPTION 'scheduled occurrence writer required' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER scheduled_occurrence_run_writer
    BEFORE INSERT ON runs FOR EACH ROW EXECUTE FUNCTION require_scheduled_occurrence_writer();
CREATE TRIGGER scheduled_occurrence_user_message_writer
    BEFORE INSERT ON messages FOR EACH ROW WHEN (NEW.role = 'user')
    EXECUTE FUNCTION require_scheduled_occurrence_writer();

CREATE TRIGGER scheduled_occurrence_manual_cancel_writer
    BEFORE UPDATE ON runs FOR EACH ROW
    WHEN (NEW.stop_reason = 'user_request' AND NEW.stop_reason IS DISTINCT FROM OLD.stop_reason)
    EXECUTE FUNCTION require_scheduled_occurrence_writer();

-- +goose Down
DROP TRIGGER scheduled_occurrence_manual_cancel_writer ON runs;
DROP TRIGGER scheduled_occurrence_user_message_writer ON messages;
DROP TRIGGER scheduled_occurrence_run_writer ON runs;
DROP FUNCTION require_scheduled_occurrence_writer();
