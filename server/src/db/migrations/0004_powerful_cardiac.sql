CREATE TABLE `deleted_scan_ai_usage` (
	`day` text NOT NULL,
	`provider` text NOT NULL,
	`model` text NOT NULL,
	`actual_input` integer NOT NULL,
	`actual_output` integer NOT NULL,
	`charged_tokens` integer NOT NULL,
	`cost_micros` integer NOT NULL,
	`unknown_calls` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `deleted_scan_ai_usage_day_provider_model_idx` ON `deleted_scan_ai_usage` (`day`,`provider`,`model`);