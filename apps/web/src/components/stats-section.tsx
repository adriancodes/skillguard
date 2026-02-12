import { getStats } from "@/lib/db/queries";
import { StatsCards } from "./stats-cards";

export async function StatsSection() {
  const stats = await getStats();
  return <StatsCards stats={stats} />;
}
