"use client";

import { Suspense } from "react";

import { AuthEntryCard } from "@/app/login/page";
import { RoePageLoader } from "@/components/loading";

export default function SignupPage() {
  return (
    <Suspense fallback={<RoePageLoader fullScreen label="Loading sign-up" />}>
      <AuthEntryCard mode="signup" />
    </Suspense>
  );
}
