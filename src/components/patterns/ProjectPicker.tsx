import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { Project } from "@/lib/api/types";

/** Project selector shared by Assets/Discovery/etc. Value "" = none chosen. */
export function ProjectPicker({
  projects,
  value,
  onChange,
  label = "Project",
  includeAll = false,
}: {
  projects: Project[];
  value: string;
  onChange: (projectId: string) => void;
  label?: string;
  includeAll?: boolean;
}) {
  return (
    <div className="flex items-center gap-2">
      <label htmlFor="project-picker" className="text-sm font-medium">
        {label}
      </label>
      <Select value={value || undefined} onValueChange={onChange}>
        <SelectTrigger id="project-picker" className="w-64" aria-label={label}>
          <SelectValue placeholder="Select a project" />
        </SelectTrigger>
        <SelectContent>
          {includeAll ? <SelectItem value="__all__">All projects</SelectItem> : null}
          {projects.map((p) => (
            <SelectItem key={p.id} value={p.id}>
              {p.name}
              {p.status === "archived" ? " (archived)" : ""}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}
