export interface Env {
  GITHUB_TOKEN: string;
  GITHUB_REPO: string;
  WORKFLOW_REF: string;
}

// Which workflow each cron starts. The keys must match `crons` in wrangler.toml
// exactly: Cloudflare passes the expression through verbatim as controller.cron.
const WORKFLOWS: Record<string, string> = {
  "8,38 * * * *": "scrape.yml",
  "28,58 * * * *": "monitor.yml",
};

export default {
  async scheduled(controller: ScheduledController, env: Env): Promise<void> {
    const workflow = WORKFLOWS[controller.cron];
    if (!workflow) {
      throw new Error(`no workflow is mapped to cron "${controller.cron}"`);
    }

    const url =
      `https://api.github.com/repos/${env.GITHUB_REPO}` +
      `/actions/workflows/${workflow}/dispatches`;

    const res = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        // GitHub rejects API requests without a User-Agent, and Workers'
        // fetch does not send one by default.
        "User-Agent": "nvd-scrape-trigger (Cloudflare Worker)",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ref: env.WORKFLOW_REF }),
    });

    const body = await res.text();
    const scheduled = new Date(controller.scheduledTime).toISOString();
    console.log(
      `dispatch ${env.GITHUB_REPO}/${workflow}@${env.WORKFLOW_REF} ` +
        `(cron ${controller.cron}, scheduled ${scheduled}): HTTP ${res.status}`,
      body.slice(0, 500),
    );

    // 204 is the only success response. Throwing marks the invocation as
    // failed in Worker logs instead of passing it off as a quiet success.
    if (res.status !== 204) {
      throw new Error(`${workflow} dispatch failed: HTTP ${res.status}: ${body.slice(0, 500)}`);
    }
  },
} satisfies ExportedHandler<Env>;
