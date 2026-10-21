import { useEffect, useState, type FormEvent } from "react";

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import * as api from "@/lib/api/client";
import { toApiError, type Project } from "@/lib/api/types";

export function EditProjectDialog({
  open,
  onOpenChange,
  profileId,
  project,
  onUpdated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profileId: string;
  project: Project;
  onUpdated: () => void | Promise<void>;
}) {
  const [name, setName] = useState(project.name);
  const [description, setDescription] = useState(project.description ?? "");
  const [tagsRaw, setTagsRaw] = useState(project.tags.join(", "));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setName(project.name);
      setDescription(project.description ?? "");
      setTagsRaw(project.tags.join(", "));
      setError(null);
    }
  }, [open, project]);

  const parseTags = (raw: string): string[] =>
    raw
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean)
      .slice(0, 20);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.updateProject(profileId, project.id, {
        name,
        description: description.trim() || null,
        tags: parseTags(tagsRaw),
      });
      await onUpdated();
      onOpenChange(false);
    } catch (err) {
      setError(toApiError(err).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <form onSubmit={(e) => void handleSubmit(e)}>
          <DialogHeader>
            <DialogTitle>Edit project</DialogTitle>
            <DialogDescription>
              Renaming a project does not change its slug or scope history.
            </DialogDescription>
          </DialogHeader>
          <div className="mt-4 space-y-4">
            <div className="space-y-2">
              <Label htmlFor="edit-proj-name">Name</Label>
              <Input
                id="edit-proj-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                autoFocus
                maxLength={120}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="edit-proj-desc">Description</Label>
              <Input
                id="edit-proj-desc"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Leave empty to clear"
                maxLength={500}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="edit-proj-tags">Tags (comma separated)</Label>
              <Input
                id="edit-proj-tags"
                value={tagsRaw}
                onChange={(e) => setTagsRaw(e.target.value)}
                placeholder="client, production"
              />
            </div>
            {error ? (
              <p className="text-sm text-destructive" role="alert">
                {error}
              </p>
            ) : null}
          </div>
          <DialogFooter className="mt-6">
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={busy}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={busy || !name.trim()}>
              {busy ? "Saving…" : "Save changes"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
