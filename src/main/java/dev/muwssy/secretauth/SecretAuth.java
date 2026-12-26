package dev.muwssy.secretauth;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import net.kyori.adventure.title.Title;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Entity;
import org.bukkit.entity.Player;
import org.bukkit.entity.Projectile;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.*;
import org.bukkit.event.inventory.*;
import org.bukkit.event.player.*;
import org.bukkit.event.vehicle.VehicleEnterEvent;
import org.bukkit.plugin.java.JavaPlugin;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;

public final class SecretAuth extends JavaPlugin implements Listener {
    private static final LegacyComponentSerializer COLORS = LegacyComponentSerializer.legacyAmpersand();
    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();
    private final ConcurrentMap<UUID, Session> sessions = new ConcurrentHashMap<>();
    private final java.util.Set<AsyncChatEvent> capturedChat = ConcurrentHashMap.newKeySet();
    // The following maps and the account database are only accessed on the server thread.
    private final Map<String, Session> owners = new HashMap<>();
    private final Map<String, Failures> failures = new HashMap<>();
    private final ReconnectSessions reconnects = new ReconnectSessions();
    private AccountStore accounts;
    private ThreadPoolExecutor crypto;
    private boolean ready;
    private boolean useUuid;
    private int timeout, maxAttempts, cooldown, minLength, maxLength, sessionSeconds;
    private boolean showTitle;

    private static final class Session {
        final Player player;
        final String key;
        final long expires;
        final InetAddress address;
        final AtomicBoolean pending = new AtomicBoolean();
        volatile boolean authorized;
        volatile boolean closing;
        Session(Player player, String key, int timeout) {
            this.player = player;
            this.key = key;
            InetSocketAddress socket = player.getAddress();
            this.address = socket == null ? null : socket.getAddress();
            expires = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeout);
        }
    }

    private record Failures(int count, long expires) {}
    private record Result(boolean matched, String newHash, Exception error) {}

    @Override public void onEnable() {
        saveDefaultConfig();
        // Add only new settings to existing 1.0 configurations.
        boolean changedConfig = false;
        if (!getConfig().contains("security.session-seconds", true)) {
            getConfig().set("security.session-seconds", 600);
            changedConfig = true;
        }
        if (!getConfig().contains("messages.reconnected", true)) {
            getConfig().set("messages.reconnected", "&a✔ Сессия восстановлена. Вводить секретное слово не нужно!");
            changedConfig = true;
        }
        if (changedConfig) saveConfig();
        sessionSeconds = bounded("security.session-seconds", 600, 0, 86400);
        timeout = bounded("security.timeout-seconds", 60, 10, 600);
        maxAttempts = bounded("security.max-attempts", 3, 1, 10);
        cooldown = bounded("security.retry-cooldown-seconds", 60, 10, 3600);
        minLength = bounded("security.min-length", 4, 1, 64);
        maxLength = bounded("security.max-length", 64, minLength, 128);
        showTitle = getConfig().getBoolean("show-title", true);
        useUuid = Bukkit.getOnlineMode();
        String identity = getConfig().getString("identity", "auto");
        if ("uuid".equalsIgnoreCase(identity)) useUuid = true;
        if ("name".equalsIgnoreCase(identity)) useUuid = false;
        accounts = new AccountStore(getDataFolder().toPath().resolve("accounts.properties"));
        crypto = new ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(16), r -> {
            Thread t = new Thread(r, "SecretAuth-crypto");
            t.setDaemon(true);
            return t;
        }, new ThreadPoolExecutor.AbortPolicy());
        try {
            accounts.load();
            ready = true;
        } catch (IOException | RuntimeException ex) {
            getLogger().log(Level.SEVERE, "Cannot load account database. All logins will be denied until repaired.", ex);
        }
        Bukkit.getPluginManager().registerEvents(this, this);
        Bukkit.getScheduler().runTaskTimer(this, this::tick, 20L, 20L);
        for (Player player : Bukkit.getOnlinePlayers()) enroll(player);
        getLogger().info("SecretAuth enabled. Identity mode: " + (useUuid ? "UUID" : "case-insensitive name"));
    }

    @Override public void onDisable() {
        ready = false;
        if (crypto != null) crypto.shutdownNow();
        sessions.clear();
        capturedChat.clear();
        owners.clear();
        failures.clear();
        reconnects.clear();
    }

    private int bounded(String path, int fallback, int min, int max) {
        return Math.max(min, Math.min(max, getConfig().getInt(path, fallback)));
    }

    private String key(Player p) {
        return useUuid ? "uuid-" + p.getUniqueId() : "name-" + p.getName().toLowerCase(Locale.ROOT);
    }

    private Component message(String key, String... pairs) {
        String value = getConfig().getString("messages." + key, key);
        for (int i = 0; i + 1 < pairs.length; i += 2)
            value = value.replace("{" + pairs[i] + "}", pairs[i + 1]);
        return COLORS.deserialize(value);
    }

    private void tell(CommandSender sender, String key, String... pairs) {
        sender.sendMessage(message(key, pairs));
    }

    private void kick(Session s, String msg, String... pairs) {
        if (s.closing) return;
        s.closing = true;
        s.player.kick(message(msg, pairs));
    }

    private void enroll(Player p) {
        String key = key(p);
        Session s = new Session(p, key, timeout);
        Session old = sessions.put(p.getUniqueId(), s);
        if (old != null && owners.get(old.key) == old) owners.remove(old.key);
        if (!ready) { kick(s, "unavailable"); return; }
        if (owners.containsKey(key)) { kick(s, "duplicate"); return; }
        owners.put(key, s);
        Failures f = currentFailures(key);
        if (f != null && f.count >= maxAttempts) { kick(s, "cooldown", "seconds", Integer.toString(cooldown)); return; }
        boolean registered = accounts.get(key) != null;
        boolean resuming = reconnects.consume(key, s.address, System.nanoTime());
        if (registered && resuming) {
            failures.remove(key);
            s.authorized = true;
            if (showTitle) p.clearTitle();
            tell(p, "reconnected");
            return;
        }
        p.closeInventory();
        if (p.isInsideVehicle()) p.leaveVehicle();
        tell(p, registered ? "login" : "register", "min", Integer.toString(minLength), "max", Integer.toString(maxLength));
        if (showTitle) {
            p.showTitle(Title.title(message(registered ? "login-title" : "register-title"), message("subtitle"),
                    Title.Times.times(Duration.ofMillis(200), Duration.ofSeconds(5), Duration.ofMillis(500))));
        }
    }

    private Failures currentFailures(String key) {
        Failures f = failures.get(key);
        if (f != null && System.nanoTime() - f.expires >= 0) {
            failures.remove(key);
            return null;
        }
        return f;
    }

    private void tick() {
        long now = System.nanoTime();
        failures.entrySet().removeIf(e -> now - e.getValue().expires >= 0);
        reconnects.expire(now);
        for (Session s : sessions.values()) {
            if (!s.authorized && !s.closing && now - s.expires >= 0) kick(s, "timeout");
        }
    }

    private boolean locked(Player p) {
        Session s = sessions.get(p.getUniqueId());
        return s == null || s.player != p || !s.authorized || s.closing;
    }

    private boolean locked(Entity entity) { return entity instanceof Player p && locked(p); }
    private boolean current(Session s) {
        return ready && sessions.get(s.player.getUniqueId()) == s
                && owners.get(s.key) == s && !s.closing && !s.authorized && s.player.isOnline();
    }

    @EventHandler(priority = EventPriority.LOWEST) public void join(PlayerJoinEvent e) { enroll(e.getPlayer()); }
    @EventHandler(priority = EventPriority.MONITOR) public void quit(PlayerQuitEvent e) {
        Session s = sessions.get(e.getPlayer().getUniqueId());
        if (s != null && s.player == e.getPlayer()) {
            if (ready && owners.get(s.key) == s && s.authorized && !s.closing
                    && accounts.get(s.key) != null) {
                reconnects.remember(s.key, s.address, System.nanoTime(), sessionSeconds);
            }
            sessions.remove(e.getPlayer().getUniqueId(), s);
            owners.remove(s.key, s);
        }
    }

    // Ordinary chat is swallowed before the default chat renderer broadcasts it.
    @EventHandler(priority = EventPriority.LOWEST) public void chat(AsyncChatEvent e) {
        Player p = e.getPlayer();
        if (!locked(p)) return;
        capturedChat.add(e);
        e.setCancelled(true);
        e.viewers().clear();
        Session s = sessions.get(p.getUniqueId());
        if (s == null || s.player != p || s.closing || !s.pending.compareAndSet(false, true)) return;
        char[] input = PLAIN.serialize(e.originalMessage()).toCharArray();
        // Keep all account and Bukkit state changes on the server thread.
        try { Bukkit.getScheduler().runTask(this, () -> submit(s, input)); }
        catch (RuntimeException ex) { Arrays.fill(input, '\0'); s.pending.set(false); }
    }

    // Reassert cancellation if another plugin changes the event at a later priority.
    @EventHandler(priority = EventPriority.HIGHEST) public void enforceChat(AsyncChatEvent e) {
        if (capturedChat.remove(e) || locked(e.getPlayer())) {
            e.setCancelled(true);
            e.viewers().clear();
        }
    }

    private void submit(Session s, char[] input) {
        if (!current(s)) { Arrays.fill(input, '\0'); s.pending.set(false); return; }
        if (System.nanoTime() - s.expires >= 0) {
            Arrays.fill(input, '\0'); kick(s, "timeout"); return;
        }
        AccountStore.Account account = accounts.get(s.key);
        boolean registration = account == null;
        if (registration && (input.length < minLength || input.length > maxLength || !isWord(input))) {
            Arrays.fill(input, '\0'); s.pending.set(false);
            tell(s.player, "invalid", "min", Integer.toString(minLength), "max", Integer.toString(maxLength));
            return;
        }
        if (!registration && (input.length == 0 || input.length > 128 || !isWord(input))) {
            Arrays.fill(input, '\0');
            wrong(s);
            return;
        }
        try {
            crypto.execute(() -> {
                Result result;
                try {
                    result = registration ? new Result(true, PasswordHash.create(input), null)
                            : new Result(PasswordHash.verify(input, account.hash()), null, null);
                } catch (Exception ex) { result = new Result(false, null, ex); }
                finally { Arrays.fill(input, '\0'); }
                Result complete = result;
                try { Bukkit.getScheduler().runTask(this, () -> finish(s, account, complete)); }
                catch (RuntimeException ignored) { s.pending.set(false); }
            });
        } catch (RejectedExecutionException ex) {
            Arrays.fill(input, '\0'); s.pending.set(false); tell(s.player, "busy");
        }
    }

    private static boolean isWord(char[] input) {
        for (char c : input) if (Character.isWhitespace(c) || Character.isSpaceChar(c) || Character.isISOControl(c)) return false;
        return true;
    }

    private void finish(Session s, AccountStore.Account original, Result result) {
        if (!current(s)) return;
        if (System.nanoTime() - s.expires >= 0) { kick(s, "timeout"); return; }
        s.pending.set(false);
        if (result.error != null) {
            getLogger().log(Level.SEVERE, "Password hashing failed.", result.error);
            kick(s, "unavailable"); return;
        }
        if (accounts.get(s.key) != original) { kick(s, "changed"); return; }
        if (!result.matched) { wrong(s); return; }
        try {
            if (original == null) accounts.put(s.key, new AccountStore.Account(s.player.getName(), result.newHash));
            else if (!original.name().equals(s.player.getName()))
                accounts.put(s.key, new AccountStore.Account(s.player.getName(), original.hash()));
        } catch (IOException ex) {
            getLogger().log(Level.SEVERE, "Cannot persist account database.", ex);
            kick(s, "unavailable"); return;
        }
        failures.remove(s.key);
        s.authorized = true;
        if (showTitle) s.player.clearTitle();
        tell(s.player, original == null ? "registered" : "success");
    }

    private void wrong(Session s) {
        s.pending.set(false);
        Failures prev = currentFailures(s.key);
        int count = prev == null ? 1 : prev.count + 1;
        failures.put(s.key, new Failures(count, System.nanoTime() + TimeUnit.SECONDS.toNanos(cooldown)));
        int remaining = maxAttempts - count;
        if (remaining <= 0) kick(s, "cooldown", "seconds", Integer.toString(cooldown));
        else tell(s.player, "wrong", "attempts", Integer.toString(remaining));
    }

    @Override public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        if (!sender.hasPermission("secretauth.admin")) { tell(sender, "no-permission"); return true; }
        if (sender instanceof Player p && locked(p)) { tell(sender, "blocked"); return true; }
        if (args.length != 2 || !args[0].equalsIgnoreCase("reset")) {
            tell(sender, "usage"); return true;
        }
        if (!ready) { tell(sender, "unavailable"); return true; }
        List<String> keys = accounts.findKeys(args[1]);
        if (keys.isEmpty()) { tell(sender, "not-found"); return true; }
        if (keys.size() != 1) { tell(sender, "ambiguous"); return true; }
        String k = keys.get(0);
        try { accounts.remove(k); }
        catch (IOException ex) {
            getLogger().log(Level.SEVERE, "Account reset failed.", ex);
            tell(sender, "unavailable"); return true;
        }
        failures.remove(k);
        reconnects.revoke(k);
        Session s = owners.get(k);
        if (s != null) { s.authorized = false; kick(s, "reset-kick"); }
        tell(sender, "reset-done", "player", args[1]);
        return true;
    }

    // Keep an unauthenticated player stationary and prevent world or inventory actions.
    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true) public void move(PlayerMoveEvent e) {
        if (!locked(e.getPlayer())) return;
        Location a = e.getFrom(), b = e.getTo();
        if (!a.getWorld().equals(b.getWorld()) || a.getX() != b.getX() || a.getY() != b.getY() || a.getZ() != b.getZ())
            e.setCancelled(true);
    }
    @EventHandler(priority = EventPriority.HIGHEST) public void teleport(PlayerTeleportEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void commands(PlayerCommandPreprocessEvent e) {
        if (locked(e.getPlayer())) { e.setCancelled(true); tell(e.getPlayer(), "blocked"); }
    }
    @EventHandler(priority = EventPriority.HIGHEST) public void interact(PlayerInteractEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void entityInteract(PlayerInteractEntityEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void entityInteractAt(PlayerInteractAtEntityEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void blockBreak(BlockBreakEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void blockPlace(BlockPlaceEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void invOpen(InventoryOpenEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void invClick(InventoryClickEvent e) { if (locked(e.getWhoClicked())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void invDrag(InventoryDragEvent e) { if (locked(e.getWhoClicked())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void pickup(EntityPickupItemEvent e) { if (locked(e.getEntity())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void drop(PlayerDropItemEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void held(PlayerItemHeldEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void swap(PlayerSwapHandItemsEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void consume(PlayerItemConsumeEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void editBook(PlayerEditBookEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void vehicle(VehicleEnterEvent e) { if (locked(e.getEntered())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void damage(EntityDamageEvent e) {
        if (locked(e.getEntity())) e.setCancelled(true);
        if (e instanceof EntityDamageByEntityEvent by) {
            Entity attacker = by.getDamager();
            if (locked(attacker) || (attacker instanceof Projectile p && p.getShooter() instanceof Player shooter && locked(shooter)))
                e.setCancelled(true);
        }
    }
    @EventHandler(priority = EventPriority.HIGHEST) public void hunger(FoodLevelChangeEvent e) { if (locked(e.getEntity())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST) public void target(EntityTargetLivingEntityEvent e) { if (locked(e.getTarget())) e.setCancelled(true); }
}
