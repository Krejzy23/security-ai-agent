CREATE TABLE `ai_actions` (
	`id` text PRIMARY KEY NOT NULL,
	`scan_id` text NOT NULL,
	`finding_id` text NOT NULL,
	`parent_id` text,
	`tool` text,
	`provider` text NOT NULL,
	`model` text NOT NULL,
	`status` text NOT NULL,
	`context` text NOT NULL,
	`result` text,
	`safe_error` text,
	`estimated_input_tokens` integer NOT NULL,
	`max_output_tokens` integer NOT NULL,
	`reserved_cost_micros` integer NOT NULL,
	`input_rate` text NOT NULL,
	`output_rate` text NOT NULL,
	`input_tokens` integer,
	`output_tokens` integer,
	`estimated_cost_micros` integer,
	`created_at` text NOT NULL,
	`approved_at` text,
	`finished_at` text,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`finding_id`) REFERENCES `findings`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`parent_id`) REFERENCES `ai_actions`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ai_actions_provider" CHECK("ai_actions"."provider" in ('openai','ollama')),
	CONSTRAINT "ai_actions_status" CHECK("ai_actions"."status" in ('pending','running','completed','failed','rejected')),
	CONSTRAINT "ai_actions_tool" CHECK("ai_actions"."tool" is null or "ai_actions"."tool" in ('scan_summary','related_findings'))
);
--> statement-breakpoint
CREATE INDEX `ai_actions_scan_idx` ON `ai_actions` (`scan_id`);--> statement-breakpoint
CREATE INDEX `ai_actions_approved_idx` ON `ai_actions` (`approved_at`);--> statement-breakpoint
CREATE UNIQUE INDEX `ai_actions_parent_idx` ON `ai_actions` (`parent_id`);