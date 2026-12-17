import type { ReactNode } from "react";
import { Badge, Card, EmptyState } from "@/components";
import { PageHeader } from "@/components/PageHeader";

export interface ModulePlaceholderProps {
  title: string;
  description: string;
  milestoneLabel: string;
  icon: ReactNode;
  emptyTitle: string;
  emptyDescription: string;
}

export function ModuleViewPage({
  title,
  description,
  milestoneLabel,
  icon,
  emptyTitle,
  emptyDescription,
}: ModulePlaceholderProps) {
  return (
    <div>
      <PageHeader
        title={title}
        description={description}
        badge={<Badge tone="neutral">{milestoneLabel}</Badge>}
      />
      <Card>
        <EmptyState icon={icon} title={emptyTitle} description={emptyDescription} />
      </Card>
    </div>
  );
}
