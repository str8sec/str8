export interface DashboardCommand {
  agent_id: string;
  action: "quarantine" | "sinkhole" | "unsinkhole" | "scan" | "restore";
  target: string;
}

export async function postCommand(command: DashboardCommand): Promise<Response> {
  const response = await fetch("/api/commands", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(command),
  });
  if (response.status === 401) {
    return new Response(
      JSON.stringify({
        error: "Sesi login berakhir atau belum terautentikasi. Silakan login ulang ke dashboard.",
      }),
      {
        status: 401,
        headers: { "Content-Type": "application/json" },
      },
    );
  }
  return response;
}
