package dev.muwssy.secretauth;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

final class AccountStore {
    record Account(String name, String hash) {}

    private final Path file;
    private Map<String, Account> accounts = new HashMap<>();

    AccountStore(Path file) { this.file = file; }

    void load() throws IOException {
        if (!Files.exists(file)) return;
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(file)) { p.load(in); }
        if (!"1".equals(p.getProperty("format"))) throw new IOException("Unknown account database format.");
        Map<String, Account> loaded = new HashMap<>();
        try {
            for (String key : p.stringPropertyNames()) {
                if (key.equals("format")) continue;
                if (!key.startsWith("uuid-") && !key.startsWith("name-"))
                    throw new IllegalArgumentException("Invalid account key.");
                String value = p.getProperty(key);
                int separator = value.indexOf('|');
                if (separator <= 0) throw new IllegalArgumentException("Invalid account.");
                String name = new String(Base64.getDecoder().decode(value.substring(0, separator)), StandardCharsets.UTF_8);
                String hash = value.substring(separator + 1);
                if (name.isBlank()) throw new IllegalArgumentException("Invalid name.");
                PasswordHash.validate(hash);
                loaded.put(key, new Account(name, hash));
            }
        } catch (IllegalArgumentException ex) {
            throw new IOException("Invalid account database.", ex);
        }
        accounts = loaded;
    }

    Account get(String key) { return accounts.get(key); }

    List<String> findKeys(String nameOrUuid) {
        List<String> keys = new ArrayList<>();
        accounts.forEach((key, account) -> {
            if (account.name().equalsIgnoreCase(nameOrUuid)
                    || key.equalsIgnoreCase("uuid-" + nameOrUuid))
                keys.add(key);
        });
        return keys;
    }

    void put(String key, Account account) throws IOException {
        Map<String, Account> next = new HashMap<>(accounts);
        next.put(key, account);
        save(next);
        accounts = next;
    }

    void remove(String key) throws IOException {
        Map<String, Account> next = new HashMap<>(accounts);
        next.remove(key);
        save(next);
        accounts = next;
    }

    private void save(Map<String, Account> next) throws IOException {
        Files.createDirectories(file.getParent());
        Properties p = new Properties();
        p.setProperty("format", "1");
        next.forEach((key, account) ->
                p.setProperty(key, Base64.getEncoder().encodeToString(account.name().getBytes(StandardCharsets.UTF_8))
                        + "|" + account.hash()));
        Path tmp = Files.createTempFile(file.getParent(), "accounts-", ".tmp");
        try {
            try (OutputStream out = Files.newOutputStream(tmp)) { p.store(out, "SecretAuth - password hashes only"); }
            try {
                Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally { Files.deleteIfExists(tmp); }
    }
}
