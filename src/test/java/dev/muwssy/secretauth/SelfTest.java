package dev.muwssy.secretauth;

import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;

public final class SelfTest {
    private static void check(boolean c, String label) {
        if (!c) throw new AssertionError(label);
        System.out.println("PASS: " + label);
    }

    public static void main(String[] args) throws Exception {
        testReconnects();
        char[] secret = "Секрет123".toCharArray();
        String hash = PasswordHash.create(secret);
        check(!hash.equals(PasswordHash.create(secret)), "random salt");
        check(PasswordHash.verify(secret, hash), "correct secret");
        check(!PasswordHash.verify("секрет123".toCharArray(), hash), "case-sensitive secret");
        check(!PasswordHash.verify("incorrect".toCharArray(), hash), "wrong secret rejected");
        Path tmp = Files.createTempDirectory("secretauth-test");
        Path db = tmp.resolve("accounts.properties");
        try {
            AccountStore store = new AccountStore(db);
            store.load();
            check(store.get("name-player") == null, "new database");
            store.put("name-player", new AccountStore.Account("Player", hash));
            check(!Files.readString(db).contains(new String(secret)), "no plaintext secret");
            AccountStore restarted = new AccountStore(db);
            restarted.load();
            check(PasswordHash.verify(secret, restarted.get("name-player").hash()), "persistent registration");
            check(restarted.findKeys("pLaYeR").size() == 1, "case-insensitive admin lookup");
            restarted.remove("name-player");
            AccountStore afterReset = new AccountStore(db);
            afterReset.load();
            check(afterReset.get("name-player") == null, "reset persisted");
            Files.writeString(db, "format=1\nname-player=broken\n");
            try {
                afterReset.load();
                throw new AssertionError("corrupt DB accepted");
            } catch (java.io.IOException expected) {
                check(true, "corrupt DB rejected");
            }
        } finally {
            Files.deleteIfExists(db);
            Files.deleteIfExists(tmp);
        }
    }

    private static void testReconnects() throws Exception {
        ReconnectSessions sessions = new ReconnectSessions();
        InetAddress ip = InetAddress.getByName("192.0.2.1");
        InetAddress another = InetAddress.getByName("192.0.2.2");
        long start = 1_000_000L;
        long tenMinutes = java.util.concurrent.TimeUnit.MINUTES.toNanos(10);
        sessions.remember("A", ip, start, 600);
        check(!sessions.consume("B", ip, start + 1), "different account denied");
        check(sessions.consume("A", ip, start + tenMinutes - 1), "same IP before 10 minutes");
        check(!sessions.consume("A", ip, start + 2), "ticket cannot be reused");
        sessions.remember("A", ip, start, 600);
        check(!sessions.consume("A", ip, start + tenMinutes), "exactly 10 minutes requires login");
        sessions.remember("A", ip, start, 600);
        check(!sessions.consume("A", another, start + 1), "different IP requires login");
        check(!sessions.consume("A", ip, start + 2), "IP mismatch invalidates ticket");
        sessions.remember("A", ip, start, 0);
        check(!sessions.consume("A", ip, start + 1), "sessions disabled");
        sessions.remember("A", null, start, 600);
        check(!sessions.consume("A", null, start + 1), "missing IP denied");
        sessions.remember("A", ip, start, 600);
        sessions.revoke("A");
        check(!sessions.consume("A", ip, start + 1), "reset invalidates ticket");
        sessions.remember("A", ip, start, 600);
        sessions.clear();
        check(!sessions.consume("A", ip, start + 1), "restart clears tickets");
        sessions.remember("A", ip, start, 600);
        sessions.expire(start + tenMinutes);
        check(!sessions.consume("A", ip, start + tenMinutes + 1), "expired tickets removed");
    }
}
