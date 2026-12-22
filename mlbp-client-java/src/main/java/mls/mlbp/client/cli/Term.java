package mls.mlbp.client.cli;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.Reader;
import java.nio.charset.Charset;
import java.util.Arrays;
import java.util.concurrent.Callable;

/**
 * Terminal I/O for the CLI: prompts, hidden input, colours and the animated step lines
 * ("Opening TLS 1.3 channel ............ DONE"). With no interactive terminal (pipes, CI) or with
 * NO_COLOR set it prints the same lines plainly, without animation or colour.
 */
class Term {

    static final int WIDTH = 50; // label + dots, before the status word

    private final BufferedReader in;
    private final PrintStream out;
    private final Console console;
    private final boolean fancy;
    private final long minStepMillis;

    private String openLabel;
    private Animator animator;

    Term(Reader in, PrintStream out, Console console, boolean fancy, long minStepMillis) {
        this.in = in instanceof BufferedReader b ? b : new BufferedReader(in);
        this.out = out;
        this.console = console;
        this.fancy = fancy;
        this.minStepMillis = fancy ? minStepMillis : 0;
    }

    static Term system(boolean plain) {
        Console c = terminal(System.console());
        boolean ansi = !System.getProperty("os.name", "").startsWith("Windows")
                || System.getenv("WT_SESSION") != null; // Windows Terminal understands ANSI
        boolean fancy = !plain && c != null && ansi && System.getenv("NO_COLOR") == null
                && !"dumb".equals(System.getenv("TERM"));
        Charset cs = c != null ? c.charset() : Charset.defaultCharset();
        return new Term(new InputStreamReader(System.in, cs), System.out, c, fancy, 280);
    }

    /** Since Java 22 System.console() can be non-null with redirected I/O; Console.isTerminal() tells. */
    private static Console terminal(Console c) {
        if (c == null) {
            return null;
        }
        try {
            Object t = Console.class.getMethod("isTerminal").invoke(c);
            return Boolean.TRUE.equals(t) ? c : null;
        } catch (ReflectiveOperationException e) {
            return c; // Java 17-21: non-null means a terminal
        }
    }

    PrintStream out() {
        return out;
    }

    boolean interactive() {
        return console != null;
    }

    // ------------------------------------------------------------------ colours

    String bold(String s) {
        return color("1", s);
    }

    String dim(String s) {
        return color("2", s);
    }

    String green(String s) {
        return color("1;32", s);
    }

    String red(String s) {
        return color("1;31", s);
    }

    String yellow(String s) {
        return color("1;33", s);
    }

    String cyan(String s) {
        return color("36", s);
    }

    private String color(String code, String s) {
        return fancy ? "\u001b[" + code + "m" + s + "\u001b[0m" : s;
    }

    void println(String s) {
        out.println(s);
        out.flush();
    }

    void println() {
        println("");
    }

    // ------------------------------------------------------------------ prompts

    /** Asks until a non-blank answer (or the default, if one is given) passes {@code check}. */
    String ask(String question, String defaultValue, Check check) {
        while (true) {
            String hint = defaultValue == null || defaultValue.isEmpty() ? "" : dim(" [" + defaultValue + "]");
            out.print("  " + cyan("?") + " " + question + hint + ": ");
            out.flush();
            String line = readLine();
            if (line == null) {
                throw new Abort("input ended");
            }
            echo(line);
            line = line.strip();
            if (line.isEmpty() && defaultValue != null) {
                line = defaultValue;
            }
            String problem = check == null ? null : check.problem(line);
            if (problem == null) {
                return line;
            }
            println("    " + red("✗ ") + problem);
        }
    }

    boolean confirm(String question, boolean defaultYes) {
        String a = ask(question + (defaultYes ? " (Y/n)" : " (y/N)"), "", v ->
                v.isEmpty() || v.matches("(?i)y|yes|n|no") ? null : "answer y or n");
        return a.isEmpty() ? defaultYes : a.toLowerCase().startsWith("y");
    }

    /** Reads without echo when there is a terminal; otherwise reads a plain line (e.g. piped input). */
    char[] secret(String question) {
        while (true) {
            char[] v;
            if (console != null) {
                v = console.readPassword("  " + cyan("?") + " " + question + ": ");
            } else {
                out.print("  " + cyan("?") + " " + question + " " + dim("(no terminal: input not hidden)") + ": ");
                out.flush();
                String line = readLine();
                v = line == null ? null : line.toCharArray();
                if (line != null) {
                    echo(line.isEmpty() ? "" : "•".repeat(Math.min(line.length(), 12)));
                }
            }
            if (v == null) {
                throw new Abort("input ended");
            }
            if (v.length > 0) {
                return v;
            }
            Arrays.fill(v, '\0');
            println("    " + red("✗ ") + "cannot be empty");
        }
    }

    /** Without a terminal nothing echoes the answer: show it, so a log of the run reads well. */
    private void echo(String answer) {
        if (console == null) {
            println(dim(answer));
        }
    }

    private String readLine() {
        try {
            return in.readLine();
        } catch (IOException e) {
            throw new Abort("cannot read input: " + e.getMessage());
        }
    }

    interface Check {
        /** @return null if fine, otherwise what is wrong */
        String problem(String value);
    }

    /** The user ended input (Ctrl-D) or input is not readable. */
    static final class Abort extends RuntimeException {
        Abort(String message) {
            super(message);
        }
    }

    // ------------------------------------------------------------------ steps

    /** Starts a step line; finish it with {@link #done}, {@link #status} or {@link #fail}. */
    synchronized void begin(String label) {
        if (openLabel != null) {
            done(null);
        }
        openLabel = label;
        if (fancy) {
            animator = new Animator(label);
            animator.start();
        }
    }

    boolean stepOpen() {
        return openLabel != null;
    }

    void done(String detail) {
        status(green("DONE"), detail);
    }

    void fail(String word) {
        status(red(word), null);
    }

    void warn(String detail) {
        status(yellow("WARN"), detail);
    }

    void status(String word, String detail) {
        Animator a;
        String label;
        synchronized (this) {
            if (openLabel == null) {
                return;
            }
            a = animator;
            label = openLabel;
            openLabel = null;
            animator = null;
        }
        if (a != null) {
            a.finish(minStepMillis);
        }
        synchronized (this) {
            out.print("\r" + line(label, WIDTH - label.length() - 3) + " " + word
                    + (detail == null || detail.isEmpty() ? "" : "  " + dim(detail)));
            out.println(fancy ? "\u001b[K" : "");
            out.flush();
        }
    }

    /** Runs {@code work} as one step: DONE with the detail it returns, FAILED if it throws. */
    <T> T step(String label, Callable<T> work, java.util.function.Function<T, String> detail) throws Exception {
        begin(label);
        T r;
        try {
            r = work.call();
        } catch (Exception | Error e) {
            fail("FAILED");
            throw e;
        }
        done(detail == null ? null : detail.apply(r));
        return r;
    }

    private String line(String label, int dots) {
        return "  " + cyan(fancy ? "▸" : ">") + " " + label + " " + dim(".".repeat(Math.max(2, dots)));
    }

    /** Redraws the open step line with growing dots and a spinner until the step finishes. */
    private final class Animator extends Thread {
        private static final String SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏";
        private final String label;
        private final long started = System.nanoTime();
        private volatile boolean stop;

        Animator(String label) {
            super("mlbpsdk-animator");
            setDaemon(true);
            this.label = label;
        }

        @Override
        public void run() {
            int max = Math.max(2, WIDTH - label.length() - 3);
            for (int tick = 0; !stop; tick++) {
                synchronized (Term.this) {
                    int dots = Math.min(max, 2 + tick / 2);
                    out.print("\r" + line(label, dots) + " ".repeat(max - dots) + " "
                            + cyan(String.valueOf(SPIN.charAt(tick % SPIN.length()))) + "\u001b[K");
                    out.flush();
                }
                try {
                    Thread.sleep(45);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }

        /** Lets the animation run at least {@code minMillis} (for readability), then stops it. */
        void finish(long minMillis) {
            long left = minMillis - (System.nanoTime() - started) / 1_000_000;
            if (left > 0) {
                try {
                    Thread.sleep(left);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            stop = true;
            try {
                join(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
