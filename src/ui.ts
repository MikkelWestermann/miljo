import { relative } from "node:path";
import { createInterface, type Interface } from "node:readline";

export interface Choice<T extends string> {
  value: T;
  label: string;
  hint?: string;
}

/** The questions the setup wizard can ask. Swappable so the wizard can be tested with scripted answers. */
export interface Asker {
  text(question: string, opts?: { default?: string; hint?: string; validate?: (value: string) => string | undefined }): Promise<string>;
  confirm(question: string, defaultValue: boolean): Promise<boolean>;
  select<T extends string>(question: string, choices: Choice<T>[], defaultValue?: T): Promise<T>;
  close(): void;
}

/** Where the wizard writes its output (stderr, or a string in tests). */
export type Out = (text: string) => void;

export function style(code: string, text: string): string {
  return process.stderr.isTTY && !process.env.NO_COLOR ? `\x1b[${code}m${text}\x1b[0m` : text;
}

export const dim = (text: string) => style("2", text);

export function warn(message: string): void {
  process.stderr.write(`${style("33", "miljo warning:")} ${message}\n`);
}

/** Path relative to the cwd, for messages. */
export function display(path: string): string {
  const rel = relative(process.cwd(), path);
  return rel && !rel.startsWith("..") ? rel : path;
}

const Q = () => style("36", "?");

/** Line-based prompts on stderr (stdout stays clean). Works in any terminal, no raw mode needed. */
export function terminalAsker(): Asker {
  let rl: Interface | undefined;
  const line = (prompt: string) =>
    new Promise<string>((resolve) => {
      rl ??= createInterface({ input: process.stdin, output: process.stderr });
      rl.once("close", () => {
        process.stderr.write("\n");
        process.exit(130);
      });
      rl.question(prompt, (answer) => {
        rl!.removeAllListeners("close");
        resolve(answer.trim());
      });
    });

  return {
    async text(question, opts = {}) {
      if (opts.hint) process.stderr.write(`${dim(opts.hint)}\n`);
      for (;;) {
        const answer = (await line(`${Q()} ${question}${opts.default ? dim(` (${opts.default})`) : ""}: `)) || opts.default || "";
        const problem = opts.validate?.(answer);
        if (!problem) return answer;
        process.stderr.write(`  ${style("31", problem)}\n`);
      }
    },
    async confirm(question, defaultValue) {
      for (;;) {
        const answer = (await line(`${Q()} ${question} ${dim(defaultValue ? "(Y/n)" : "(y/N)")} `)).toLowerCase();
        if (!answer) return defaultValue;
        if (["y", "yes"].includes(answer)) return true;
        if (["n", "no"].includes(answer)) return false;
      }
    },
    async select(question, choices, defaultValue) {
      const def = Math.max(0, choices.findIndex((c) => c.value === defaultValue));
      process.stderr.write(`${Q()} ${question}\n`);
      choices.forEach((c, i) => {
        const marker = i === def ? style("36", "›") : " ";
        process.stderr.write(`  ${marker} ${i + 1}. ${c.label}${c.hint ? dim(`  ${c.hint}`) : ""}\n`);
      });
      for (;;) {
        const answer = await line(`  ${dim(`choose 1-${choices.length}`)} ${dim(`(${def + 1})`)}: `);
        if (!answer) return choices[def]!.value;
        const n = Number(answer);
        if (Number.isInteger(n) && n >= 1 && n <= choices.length) return choices[n - 1]!.value;
        const byName = choices.find((c) => c.value === answer || c.label.toLowerCase() === answer.toLowerCase());
        if (byName) return byName.value;
      }
    },
    close() {
      rl?.removeAllListeners("close");
      rl?.close();
    },
  };
}

/** Read a line from the terminal without echoing it. */
export function promptHidden(question: string): Promise<string> {
  const stdin = process.stdin;
  process.stderr.write(question);
  return new Promise((resolve) => {
    let value = "";
    const finish = () => {
      stdin.off("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write("\n");
    };
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n" || ch === "\u0004") {
          finish();
          return resolve(value);
        }
        if (ch === "\u0003") {
          finish();
          process.exit(130);
        }
        if (ch === "\u007f" || ch === "\b") value = Array.from(value).slice(0, -1).join("");
        else if (ch >= " " || ch === "\t") value += ch;
      }
    };
    stdin.setEncoding("utf8");
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on("data", onData);
  });
}
