-- Name of the daemon configuration the controller last sent the device:
-- the assignment it matched, or `default`. NULL until a controller that
-- records it sends the device a configuration.
ALTER TABLE devices ADD COLUMN daemon_config_name TEXT;
