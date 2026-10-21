import { useState } from "react";
import { Check, Copy } from "lucide-react";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/** Small copy-to-clipboard button for code/evidence blocks. */
export function CopyButton({
  text,
  label = "Copy",
  className,
  dark = false,
}: {
  text: string;
  label?: string;
  className?: string;
  dark?: boolean;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      /* clipboard unavailable (permissions) — silent no-op */
    }
  };

  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      onClick={() => void handleCopy()}
      className={cn(
        "h-6 gap-1 px-1.5 text-[11px]",
        dark && "text-[#8B949E] hover:bg-white/10 hover:text-white",
        className,
      )}
      aria-label={copied ? "Copied" : `Copy ${label.toLowerCase()}`}
    >
      {copied ? <Check className="h-3 w-3 text-emerald-500" aria-hidden /> : <Copy className="h-3 w-3" aria-hidden />}
      {copied ? "Copied" : label}
    </Button>
  );
}
