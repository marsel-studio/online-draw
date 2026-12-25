CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, admin_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS participants (event_id TEXT NOT NULL REFERENCES events(id), id TEXT NOT NULL, name TEXT NOT NULL, pin_hash TEXT NOT NULL, target_id TEXT NOT NULL, drawn_at TEXT, PRIMARY KEY(event_id,id), UNIQUE(event_id,target_id));
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS attempts (event_id TEXT NOT NULL, bucket TEXT NOT NULL, window INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(event_id,bucket,window));
