package dev.muwssy.secretauth;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Short-lived, one-use reconnect tickets. Access only on the server thread. */
final class ReconnectSessions {
    private record Ticket(InetAddress address, long expires) {}
    private final Map<String, Ticket> tickets = new HashMap<>();

    void remember(String key, InetAddress address, long now, int seconds) {
        tickets.remove(key);
        if (address != null && seconds > 0) {
            tickets.put(key, new Ticket(address, now + TimeUnit.SECONDS.toNanos(seconds)));
        }
    }

    boolean consume(String key, InetAddress address, long now) {
        Ticket ticket = tickets.remove(key);
        return ticket != null && address != null && ticket.address.equals(address)
                && now - ticket.expires < 0;
    }

    void expire(long now) {
        tickets.entrySet().removeIf(entry -> now - entry.getValue().expires >= 0);
    }

    void revoke(String key) { tickets.remove(key); }
    void clear() { tickets.clear(); }
}
