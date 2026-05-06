package com.javaftp.client;

import com.javaftp.util.Logger;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;
import java.util.Scanner;

/**
 * Interactive command-line interface for the JavaFTP client.
 *
 * <p>Commands:
 * <pre>
 *   login &lt;user&gt; &lt;pass&gt;   Authenticate with the server
 *   put &lt;localFile&gt;        Upload a file (remote name = basename)
 *   put &lt;local&gt; &lt;remote&gt;  Upload with explicit remote name
 *   get &lt;remoteFile&gt;       Download to current directory
 *   get &lt;remote&gt; &lt;local&gt;  Download to explicit local path
 *   ls                     List files on the server
 *   ping                   Send a PING and print RTT
 *   quit / exit            Disconnect and exit
 * </pre>
 */
public class CLI {

    private static final Logger log = Logger.forClass(CLI.class);

    private final FTPClient       client;
    private final TransferManager transfer;

    public CLI(FTPClient client, Properties config) {
        this.client   = client;
        this.transfer = new TransferManager(client, config);
    }

    // ── Main loop ─────────────────────────────────────────────────────────

    public void run() {
        System.out.println("JavaFTP Client ready. Type 'help' for commands.");
        try (Scanner sc = new Scanner(System.in)) {
            while (true) {
                System.out.print("jftp> ");
                System.out.flush();
                if (!sc.hasNextLine()) break;
                String line = sc.nextLine().trim();
                if (line.isEmpty()) continue;

                // Quote-aware tokenizer: handles paths with spaces
                // Supports: put /path/with spaces/file.png
                //           put "/path/with spaces/file.png" remote.png
                String[] parts = tokenize(line);
                if (parts.length == 0) continue;
                String cmd = parts[0].toLowerCase();

                try {
                    switch (cmd) {
                        case "help"  -> printHelp();
                        case "ping"  -> doPing();
                        case "login" -> doLogin(parts);
                        case "put"   -> doPut(parts);
                        case "get"   -> doGet(parts);
                        case "ls"    -> doLs();
                        case "quit", "exit" -> { doExit(); return; }
                        default -> System.out.println("Unknown command. Type 'help'.");
                    }
                } catch (IOException e) {
                    System.err.println("Error: " + e.getMessage());
                    log.error("CLI command error", e);
                }
            }
        }
    }

    /**
     * Tokenizes a command line respecting double-quoted strings.
     * Unquoted spaces split tokens; quoted spans preserve spaces.
     * Example: put "/my path/file.png" remote.png  → ["put", "/my path/file.png", "remote.png"]
     * Example: put /my path/file.png               → ["put", "/my path/file.png"]  (greedy for put/get)
     */
    static String[] tokenize(String line) {
        java.util.List<String> tokens = new java.util.ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;

        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ' ' && !inQuotes) {
                if (current.length() > 0) {
                    tokens.add(current.toString());
                    current.setLength(0);
                }
            } else {
                current.append(c);
            }
        }
        if (current.length() > 0) tokens.add(current.toString());

        // For put/get: if more than 2 tokens and token[0] is put/get,
        // re-join tokens 1..N-1 as the local path (last token is remote/local name if it
        // doesn't look like an absolute path; otherwise all tokens form the path).
        if (tokens.size() > 2) {
            String cmd = tokens.get(0).toLowerCase();
            if (cmd.equals("put") || cmd.equals("get")) {
                // Check if token[1] looks like a bare filename (no path separator) —
                // meaning what follows is the second argument (local/remote path with spaces).
                String firstArg  = tokens.get(1);
                String lastToken = tokens.get(tokens.size() - 1);
                boolean firstArgIsBare = !firstArg.contains("/") && !firstArg.contains("\\");
                boolean lastIsBareFilename = !lastToken.contains("/") && !lastToken.contains("\\");

                if (firstArgIsBare && !lastIsBareFilename) {
                    // e.g. get hello.webm /path with spaces/dir/
                    // tokens[1] = remote name, tokens[2..N] = local path with spaces
                    String secondPath = String.join(" ", tokens.subList(2, tokens.size()));
                    return new String[]{cmd, firstArg, secondPath};
                } else if (!firstArgIsBare && lastIsBareFilename) {
                    // e.g. put /path with spaces/file.png remote.png
                    // tokens[1..N-1] = local path with spaces, tokens[N] = remote bare name
                    String firstPath = String.join(" ", tokens.subList(1, tokens.size() - 1));
                    return new String[]{cmd, firstPath, lastToken};
                } else {
                    // Both args are paths (or both are bare names) — join all after cmd as one path
                    String path = String.join(" ", tokens.subList(1, tokens.size()));
                    return new String[]{cmd, path};
                }
            }
        }
        return tokens.toArray(new String[0]);
    }

    // ── Commands ──────────────────────────────────────────────────────────

    private void doPing() throws IOException {
        long rtt = client.ping();
        System.out.printf("PONG — RTT: %d ms%n", rtt);
    }

    private void doLogin(String[] parts) throws IOException {
        if (parts.length < 3) { System.out.println("Usage: login <user> <pass>"); return; }
        transfer.auth(parts[1], parts[2]);
        System.out.println("Authenticated successfully.");
    }

    private void doPut(String[] parts) throws IOException {
        if (parts.length < 2) { System.out.println("Usage: put <localFile> [remoteName]"); return; }
        var local  = Paths.get(parts[1]);
        var remote = parts.length > 2 ? parts[2] : local.getFileName().toString();
        System.out.printf("Uploading '%s' as '%s'...%n", local, remote);
        transfer.upload(local, remote);
        System.out.println("Upload complete.");
    }

    private void doGet(String[] parts) throws IOException {
        if (parts.length < 2) { System.out.println("Usage: get <remoteFile> [localPath]"); return; }
        String remote     = parts[1];
        String remoteName = Paths.get(remote).getFileName().toString();
        Path   local      = resolveLocalPath(
                parts.length > 2 ? parts[2] : remoteName,
                remoteName);
        System.out.printf("Downloading '%s' to '%s'...%n", remote, local);
        transfer.download(remote, local);
        System.out.println("Download complete.");
    }

    /**
     * Resolves the effective local file path for a download.
     * If {@code userPath} refers to an existing directory (or ends with '/' / File.separator),
     * the remote filename is appended so we never try to write into a directory as a file.
     *
     * @param userPath   the path the user typed (may be a dir or a file path)
     * @param remoteName the bare filename of the remote file (used as fallback leaf name)
     * @return a Path that points to a regular file destination, never a directory
     */
    private static Path resolveLocalPath(String userPath, String remoteName) {
        Path p = Paths.get(userPath);
        // Treat it as a directory if it exists as one, OR if user added a trailing separator
        boolean trailingSep = userPath.endsWith("/") || userPath.endsWith(java.io.File.separator);
        if (Files.isDirectory(p) || trailingSep) {
            // Strip trailing separator before resolving to avoid double-separator issues
            if (trailingSep) p = Paths.get(userPath.replaceAll("[/\\\\]+$", ""));
            return p.resolve(remoteName);
        }
        return p;
    }

    private void doLs() throws IOException {
        String listing = transfer.list();
        if (listing == null || listing.isBlank()) {
            System.out.println("(empty)");
        } else {
            System.out.println(listing);
        }
    }

    private void doExit() throws IOException {
        client.disconnect();
        System.out.println("Disconnected. Bye.");
    }

    private void printHelp() {
        System.out.println("""
                Commands:
                  login <user> <pass>    Authenticate
                  put <local> [remote]   Upload file
                  get <remote> [local]   Download file
                  ls                     List remote files
                  ping                   PING server
                  quit / exit            Disconnect and exit
                """);
    }

    // ── Entry point ───────────────────────────────────────────────────────

    public static void main(String[] args) throws Exception {
        Properties config = FTPClient.loadProperties();
        FTPClient client = new FTPClient(config);
        client.connect();
        new CLI(client, config).run();
    }
}
