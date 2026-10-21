import { useState, type FormEvent } from "react";
import { AlertTriangle } from "lucide-react";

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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { SCOPE_KIND_HINTS, SCOPE_KIND_LABELS, EffectBadge } from "@/components/patterns/ScopeKindBadge";
import { SCOPE_KIND_EXAMPLES } from "@/components/labels";
import * as api from "@/lib/api/client";
import { toApiError, type RuleEffect, type ScopeKind, type ScopeRule } from "@/lib/api/types";

const KINDS: ScopeKind[] = ["domain", "hostname", "ip_address", "cidr", "url", "repository"];

export function AddScopeRuleDialog({
  open,
  onOpenChange,
  profileId,
  projectId,
  onAdded,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profileId: string;
  projectId: string;
  onAdded: (rule: ScopeRule) => void;
}) {
  const [kind, setKind] = useState<ScopeKind>("domain");
  const [effect, setEffect] = useState<RuleEffect>("allow");
  const [value, setValue] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const created = await api.addScopeRule(
        profileId,
        projectId,
        kind,
        value,
        effect,
        label.trim() || null,
      );
      onAdded(created);
      setValue("");
      setLabel("");
      setKind("domain");
      setEffect("allow");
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
            <DialogTitle>Add scope rule</DialogTitle>
            <DialogDescription>
              Only add targets you are authorized to assess. Deny rules always
              take precedence over allow rules.
            </DialogDescription>
          </DialogHeader>

          <div className="mt-4 space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-2">
                <Label htmlFor="rule-kind">Type</Label>
                <Select
                  value={kind}
                  onValueChange={(v) => setKind(v as ScopeKind)}
                >
                  <SelectTrigger id="rule-kind" aria-label="Rule type">
                    <SelectValue placeholder="Type" />
                  </SelectTrigger>
                  <SelectContent>
                    {KINDS.map((k) => (
                      <SelectItem key={k} value={k}>
                        {SCOPE_KIND_LABELS[k]}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="rule-effect">Effect</Label>
                <Select
                  value={effect}
                  onValueChange={(v) => setEffect(v as RuleEffect)}
                >
                  <SelectTrigger id="rule-effect" aria-label="Rule effect">
                    <SelectValue placeholder="Effect" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="allow">Allow</SelectItem>
                    <SelectItem value="deny">Deny</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="space-y-2">
              <Label htmlFor="rule-value">Value</Label>
              <Input
                id="rule-value"
                value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder={SCOPE_KIND_EXAMPLES[kind]}
                autoFocus
                autoComplete="off"
                spellCheck={false}
                aria-describedby="rule-hint"
              />
              <p id="rule-hint" className="text-xs text-muted-foreground">
                {SCOPE_KIND_HINTS[kind]}
                {kind === "domain" ? " A leading *. matches subdomains only, never the apex." : ""}
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="rule-label">Label (optional)</Label>
              <Input
                id="rule-label"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. Client-owned production domain"
                maxLength={200}
              />
            </div>

            {effect === "deny" ? (
              <p className="flex items-start gap-2 rounded-md border border-severity-medium/40 bg-severity-medium/10 px-3 py-2 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-severity-medium" aria-hidden />
                <span>
                  Deny rules win over allow rules. Targets matching this rule
                  will never be actively tested, even inside an allowed domain.
                </span>
              </p>
            ) : (
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <EffectBadge effect={effect} />
                <span>
                  Active testing will only be permitted inside allow rules like
                  this — and only after you confirm a scan.
                </span>
              </div>
            )}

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
            <Button
              type="submit"
              variant={effect === "deny" ? "destructive" : "default"}
              disabled={busy || !value.trim()}
            >
              {busy ? "Adding…" : effect === "deny" ? "Add deny rule" : "Add allow rule"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
