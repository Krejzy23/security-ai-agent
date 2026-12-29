ALTER TABLE `ai_actions` ADD `experiment` text;--> statement-breakpoint
ALTER TABLE `memory_entries` ADD `explanation_rating` text;--> statement-breakpoint
ALTER TABLE `memory_entries` ADD `remediation_rating` text;--> statement-breakpoint
ALTER TABLE `memory_entries` ADD `applied` integer;--> statement-breakpoint
ALTER TABLE `memory_entries` ADD `retest_scan_id` text REFERENCES scans(id) ON DELETE SET NULL;--> statement-breakpoint
ALTER TABLE `memory_entries` ADD `observation` text;