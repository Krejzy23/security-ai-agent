CREATE TABLE `memory_entries` (
	`id` text PRIMARY KEY NOT NULL,
	`project_id` text NOT NULL,
	`scan_id` text,
	`finding_id` text,
	`action_id` text,
	`kind` text NOT NULL,
	`verdict` text,
	`expected_priority` text,
	`rating` text,
	`outcome` text,
	`note` text NOT NULL,
	`remembered` integer DEFAULT false NOT NULL,
	`created_at` text NOT NULL,
	`revoked_at` text,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`finding_id`) REFERENCES `findings`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`action_id`) REFERENCES `ai_actions`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "memory_kind" CHECK("memory_entries"."kind" in ('finding_review','ai_feedback','project_note','test_observation')),
	CONSTRAINT "memory_verdict" CHECK("memory_entries"."verdict" is null or "memory_entries"."verdict" in ('unreviewed','confirmed','false_positive')),
	CONSTRAINT "memory_priority" CHECK("memory_entries"."expected_priority" is null or "memory_entries"."expected_priority" in ('urgent','high','normal','low','unknown')),
	CONSTRAINT "memory_rating" CHECK("memory_entries"."rating" is null or "memory_entries"."rating" in ('helpful','partial','incorrect')),
	CONSTRAINT "memory_outcome" CHECK("memory_entries"."outcome" is null or "memory_entries"."outcome" in ('passed','failed','inconclusive')),
	CONSTRAINT "memory_scope" CHECK(("memory_entries"."kind" = 'project_note' and "memory_entries"."scan_id" is null and "memory_entries"."finding_id" is null and "memory_entries"."action_id" is null) or ("memory_entries"."kind" in ('finding_review','test_observation') and "memory_entries"."scan_id" is not null and "memory_entries"."finding_id" is not null and "memory_entries"."action_id" is null) or ("memory_entries"."kind" = 'ai_feedback' and "memory_entries"."scan_id" is not null and "memory_entries"."finding_id" is not null and "memory_entries"."action_id" is not null))
);
--> statement-breakpoint
CREATE INDEX `memory_project_idx` ON `memory_entries` (`project_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `memory_finding_idx` ON `memory_entries` (`finding_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `memory_action_idx` ON `memory_entries` (`action_id`,`created_at`);--> statement-breakpoint
ALTER TABLE `ai_actions` ADD `memory_entry_ids` text DEFAULT '[]' NOT NULL;