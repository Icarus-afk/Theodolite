import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useApp } from "@/context/AppContext";
import { toApiError } from "@/lib/api/types";

/** First-run screen: create the first local profile. Shown only when the
 * database has no profiles yet (real state, no fake data). */
export function Onboarding() {
  const app = useApp();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await app.createProfile(name);
    } catch (err) {
      setError(toApiError(err).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/40 p-4">
      <Card className="w-full max-w-md">
        <CardHeader className="items-center text-center">
          <img src="/icon.png" alt="Theodolite" className="mb-2 h-14 w-14 rounded-xl shadow-sm" />
          <CardTitle className="text-xl">Welcome to Theodolite</CardTitle>
          <CardDescription>
            Theodolite is a local-first security workstation for authorized
            assessments. Everything — projects, scope, findings — stays on
            this machine. Start by creating a local profile.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="onboard-name">Your name for this profile</Label>
              <Input
                id="onboard-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Ana Analyst"
                autoFocus
                maxLength={120}
                aria-describedby={error ? "onboard-error" : "onboard-hint"}
              />
              <p id="onboard-hint" className="text-xs text-muted-foreground">
                You can add more profiles later. Profiles separate projects on
                this machine; they are not a security boundary against other
                people who can use this computer.
              </p>
            </div>
            {error ? (
              <p id="onboard-error" className="text-sm text-destructive" role="alert">
                {error}
              </p>
            ) : null}
            <Button type="submit" className="w-full" disabled={busy || !name.trim()}>
              {busy ? "Creating…" : "Create profile and continue"}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
