-- Labels the device reported in its last Hello (`controller.labels` in its
-- local configuration file), as a JSON object; NULL when it reported none.
ALTER TABLE devices ADD COLUMN labels_json TEXT;
