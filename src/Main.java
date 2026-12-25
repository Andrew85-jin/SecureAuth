import model.PasswordRecord;
import model.User;
import service.AuthService;
import service.PasswordHasher;
import service.PwnedPasswordsClient;
import service.UserStore;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;

public final class Main {

    private static final Path DB = Path.of("data", "demo-users.db");
    private static final String STRONG = "wV7!qZ2#rT9$kL4@nM6x";
    private static final String WRONG = "Wrong-Pass-1!";

    private static AuthService auth;
    private static PasswordHasher hasher;
    private static PwnedPasswordsClient pwned;

    public static void main(String[] args) throws IOException {
        prepareDatabase();

        UserStore store = UserStore.open(DB);
        hasher = new PasswordHasher();
        pwned = new PwnedPasswordsClient();
        auth = new AuthService(store, hasher, pwned);

        if (!warmUpHibp()) {
            System.out.println();
            System.out.println("Демонстрацію перервано: HIBP недоступний, а перевірка на витоки");
            System.out.println("налаштована fail-closed — реєстрація без неї неможлива.");
            return;
        }

        if (!scenarioRegistration()) {
            System.out.println();
            System.out.println("Демонстрацію перервано: базовий користувач не створений.");
            return;
        }

        scenarioLogin();
        scenarioBreached();
        scenarioLockout();
        double averageMs = scenarioTiming();
        scenarioEstimate(averageMs);
        showDatabase();
    }


    private static boolean scenarioRegistration() {
        section("1. РЕЄСТРАЦІЯ");

        boolean base = attempt("' Student ' + сильний пароль",
                () -> auth.register(" Student ", STRONG.toCharArray()));

        attempt("'student' повторно",
                () -> auth.register("student", "Other-Pass-2026!".toCharArray()));
        attempt("логін 'ab'",
                () -> auth.register("ab", STRONG.toCharArray()));
        attempt("пароль 'short'",
                () -> auth.register("carol", "short".toCharArray()));

        return base;
    }


    private static void scenarioLogin() {
        section("2. ВХІД");

        attemptValue("'STUDENT ' + правильний",
                () -> auth.login("STUDENT ", STRONG.toCharArray()));
        attempt("'student' + невірний",
                () -> auth.login("student", WRONG.toCharArray()));
        attempt("'ghost' + будь-який",
                () -> auth.login("ghost", WRONG.toCharArray()));

        System.out.println("  ^ повідомлення однакові: існування логіна не розкривається");
    }


    private static void scenarioBreached() {
        section("3. ПАРОЛЬ ІЗ ВИТОКУ (HIBP)");

        try {
            int hits = pwned.count("password".toCharArray());
            System.out.println("  'password' зустрічається " + hits + " разів");

            int safe = pwned.count(STRONG.toCharArray());
            System.out.println("  демо-пароль зустрічається " + safe + " разів");
        } catch (RuntimeException e) {
            System.out.println("  HIBP недоступний: " + e.getMessage());
        }

        attempt("реєстрація 'bob' / 'password'",
                () -> auth.register("bob", "password".toCharArray()));
    }


    private static void scenarioLockout() {
        section("4. БЛОКУВАННЯ: 5 НЕВДАЧ / 300 с");

        attempt("реєстрація 'locked.user'",
                () -> auth.register("locked.user", STRONG.toCharArray()));

        for (int i = 1; i <= 6; i++) {
            int n = i;
            attempt("locked.user, спроба " + n,
                    () -> auth.login("locked.user", WRONG.toCharArray()));
        }
    }


    private static double scenarioTiming() {
        section("5. ВАРТІСТЬ Argon2id");
        System.out.printf(Locale.ROOT, "  m=%d KiB, t=%d, p=%d%n",
                PasswordHasher.MEMORY_KIB, PasswordHasher.ITERATIONS, PasswordHasher.PARALLELISM);

        List<Long> hashTimes = new ArrayList<>();
        for (int i = 1; i <= 3; i++) {
            int n = i;
            long ms = time(() -> hasher.hash((STRONG + n).toCharArray()));
            hashTimes.add(ms);
            System.out.println("  hash #" + n + ": " + ms + " мс");
        }

        double average = hashTimes.stream().mapToLong(Long::longValue).average().orElse(0);

        PasswordRecord record = hasher.hash(STRONG.toCharArray());
        long ok = time(() -> hasher.verify(STRONG.toCharArray(), record));
        long bad = time(() -> hasher.verify(WRONG.toCharArray(), record));

        System.out.println("  verify (правильний): " + ok + " мс");
        System.out.println("  verify (невірний):   " + bad + " мс");

        attempt("реєстрація 'timing.user'",
                () -> auth.register("timing.user", STRONG.toCharArray()));

        long existing = time(() -> auth.login("timing.user", WRONG.toCharArray()));
        long unknown = time(() -> auth.login("no-such-user", WRONG.toCharArray()));

        System.out.println("  вхід, існуючий + невірний: " + existing + " мс");
        System.out.println("  вхід, неіснуючий:          " + unknown + " мс");

        return average;
    }


    private static void scenarioEstimate(double averageMs) {
        section("6. ОЦІНКА ПЕРЕБОРУ 1 000 000 СПРОБ");

        double perAttempt = averageMs / 1000.0;
        double total = 1_000_000 * perAttempt;

        System.out.printf(Locale.ROOT, "  одна спроба:            %.3f с%n", perAttempt);
        System.out.printf(Locale.ROOT, "  один потік:             %.0f с = %.1f год = %.1f діб%n",
                total, total / 3600, total / 86400);

        int cores = Runtime.getRuntime().availableProcessors();
        System.out.printf(Locale.ROOT, "  %d потоків (приблизно): %.1f діб%n",
                cores, total / cores / 86400);

        double lockout = 1_000_000 / 5.0 * 300;
        System.out.printf(Locale.ROOT, "  з блокуванням 5/300 с:  %.1f діб = %.1f років%n",
                lockout / 86400, lockout / 86400 / 365);
    }


    private static void showDatabase() throws IOException {
        section("7. ФАЙЛ " + DB);
        for (String line : Files.readAllLines(DB)) {
            System.out.println("  " + line);
        }
    }


    private static boolean warmUpHibp() {
        System.out.println("Перевірка зв'язку з HIBP (перший TLS-коннект буває повільним)...");
        for (int i = 1; i <= 3; i++) {
            try {
                int hits = pwned.count(STRONG.toCharArray());
                System.out.println("  зв'язок є, демо-пароль у витоках: " + hits);
                return true;
            } catch (RuntimeException e) {
                System.out.println("  спроба " + i + ": " + e.getMessage());
            }
        }
        return false;
    }

    private static void prepareDatabase() throws IOException {
        Files.createDirectories(DB.getParent());
        boolean deleted = Files.deleteIfExists(DB);
        System.out.println("Демо-база: " + DB.toAbsolutePath()
                + (deleted ? " (старі дані видалено)" : " (створено)"));
    }

    private static void section(String title) {
        System.out.println();
        System.out.println("=== " + title + " ===");
    }

    private static boolean attempt(String name, Runnable action) {
        try {
            action.run();
            System.out.printf("  %-32s OK%n", name);
            return true;
        } catch (AuthService.AuthException e) {
            System.out.printf("  %-32s відмова: %s%n", name, e.getMessage());
            return false;
        } catch (RuntimeException e) {
            System.out.printf("  %-32s %s: %s%n", name,
                    e.getClass().getSimpleName(), e.getMessage());
            return false;
        }
    }

    private static <T> void attemptValue(String name, Supplier<T> action) {
        try {
            T value = action.get();
            System.out.printf("  %-32s OK%n", name);
            System.out.println("      -> " + value);
        } catch (AuthService.AuthException e) {
            System.out.printf("  %-32s відмова: %s%n", name, e.getMessage());
        } catch (RuntimeException e) {
            System.out.printf("  %-32s %s: %s%n", name,
                    e.getClass().getSimpleName(), e.getMessage());
        }
    }

    private static long time(Runnable action) {
        long start = System.nanoTime();
        try {
            action.run();
        } catch (RuntimeException ignored) {

        }
        return (System.nanoTime() - start) / 1_000_000;
    }
}