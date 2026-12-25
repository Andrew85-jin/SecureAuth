package service;

import model.PasswordRecord;
import model.User;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

public class AuthService {
    private static final int MAX_FAILURES = 5;
    private static final Duration LOCKOUT = Duration.ofSeconds(300);
    private static final int MIN_PASSWORD = 8;
    private static final int MAX_PASSWORD = 128;
    private static final Pattern LOGIN = Pattern.compile("[a-z0-9._-]{3,32}");

    private final UserStore store;
    private final PasswordHasher hasher;
    private final PwnedPasswordsClient pwned;
    private final Map<String, Attempts> attempts = new HashMap<>();
    private final PasswordRecord dummy;

    public AuthService(UserStore store, PasswordHasher hasher, PwnedPasswordsClient pwned){
        if (store == null || hasher == null || pwned == null){
            throw new IllegalArgumentException("залежності не можуть бути null");
        }

        this.store = store;
        this.hasher = hasher;
        this.pwned = pwned;
        this.dummy = hasher.hash("dummy-password-for-timing".toCharArray());
    }

    public void register(String rawLogin, char[] password){
        String login = canonical(rawLogin);

        if(!LOGIN.matcher(login).matches()){
            throw new AuthException("логін: 3–32 символи, малі латинські літери, цифри, . _ -");
        }

        if(password == null ||password.length < MIN_PASSWORD || password.length > MAX_PASSWORD){
            throw new AuthException("пароль має бути від 8 до 128 символів");
        }

        if(store.find(login).isPresent()){
            throw new AuthException("логін уже зайнятий");
        }

        try {
            if(pwned.count(password) > 0){
                throw new AuthException("цей пароль знайдено у витоках, оберіть інший");
            }
        }catch (IllegalStateException e){
            throw new AuthException("перевірка на витоки недоступна, спробуйте пізніше", e);
        }

        store.add(new User(login, hasher.hash(password)));
        store.save();
    }

    public User login(String rawLogin, char[] password){
        String login = canonical(rawLogin);
        Instant now = Instant.now();

        cleanup(now);
        ensureNotLocked(login, now);

        Optional<User> found = store.find(login);
        PasswordRecord record = found.map(User::password).orElse(dummy);

        boolean matches = password != null && password.length > 0 && hasher.verify(password, record);

        if (found.isEmpty() || !matches) {
            recordFailure(login, now);
            throw new AuthException("невірний логін або пароль");
        }

        attempts.remove(login);
        return found.get();

    }

    private void ensureNotLocked(String login, Instant now) {
        Attempts a = attempts.get(login);
        if(a == null || a.blockedUntil == null || !now.isBefore(a.blockedUntil)){
            return;
        }

        long seconds = Math.max(1, Duration.between(now, a.blockedUntil).toSeconds());
        throw new AuthException("забагато невдалих спроб. Спробуйте через " + seconds + " с");
    }

    private void recordFailure(String login, Instant now) {
        Attempts a = attempts.computeIfAbsent(login, k -> new Attempts());

        if(a.lastFailure == null || now.isAfter(a.lastFailure.plus(LOCKOUT))){
            a.count = 0;
        }

        a.count++;
        a.lastFailure = now;

        if (a.count >= MAX_FAILURES) {
            a.blockedUntil = now.plus(LOCKOUT);
            a.count = 0;
        }
    }

    private void cleanup(Instant now) {
        attempts.entrySet().removeIf(e -> e.getValue().isExpired(now));
    }

    private static String canonical(String raw) {
        return raw == null ? "" : raw.strip().toLowerCase(Locale.ROOT);
    }
    private static final class Attempts {
        private int count;
        private Instant lastFailure;
        private Instant blockedUntil;

        private boolean isExpired(Instant now) {
            boolean blockOver = blockedUntil == null || !now.isBefore(blockedUntil);
            boolean failuresOld = lastFailure == null || now.isAfter(lastFailure.plus(LOCKOUT));
            return blockOver && failuresOld;
        }
    }

    public static final class AuthException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        AuthException(String message) {
            super(message);
        }

        AuthException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
