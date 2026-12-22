CREATE TABLE `vulnerability_workflows` (
	`id` text PRIMARY KEY NOT NULL,
	`project_id` text NOT NULL,
	`status` text NOT NULL,
	`priority` text NOT NULL,
	`assignee` text NOT NULL,
	`note` text NOT NULL,
	`updated_at` text NOT NULL,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "vulnerability_status" CHECK("vulnerability_workflows"."status" in ('open','in_progress','accepted_risk','resolved')),
	CONSTRAINT "vulnerability_priority" CHECK("vulnerability_workflows"."priority" in ('unset','urgent','high','normal','low'))
);
