"use client";

import { Link2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";

export function ShareButton() {
  function handleCopy() {
    navigator.clipboard.writeText(window.location.href).then(() => {
      toast.success("Link copied to clipboard");
    });
  }

  return (
    <Button variant="outline" size="sm" onClick={handleCopy}>
      <Link2 className="mr-1.5 h-3.5 w-3.5" />
      Copy link
    </Button>
  );
}
