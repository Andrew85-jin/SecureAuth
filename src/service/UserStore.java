package service;

import model.User;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.*;

public class UserStore {
    private final Path path;
    private final Map<String, User> users = new HashMap<>();

    private UserStore(Path path){
        this.path = path;
    }

    public static UserStore open(Path path){
        if(path == null || path.getFileName() == null) {
            throw new IllegalArgumentException("Потрібен шлях до файлу");
        }
        UserStore store = new UserStore(path);
        if(Files.exists(path)){
            store.load();
        }
        return store;
    }

    public Optional<User> find(String login){
        return Optional.ofNullable(users.get(login));
    }

    public int size(){
        return users.size();
    }

    public void add(User user){
        if(user == null){
            throw new IllegalArgumentException("Користувач не може бути null");
        }

        if(users.putIfAbsent(user.login(), user) != null){
            throw new IllegalArgumentException("логін уже існує: " + user.login());
        }
    }

    public void save(){
        Path tmp = path.resolveSibling(path.getFileName() + ".tmp");
        try{
            Files.createDirectories(path.toAbsolutePath().getParent());
            List<String> lines = new ArrayList<>();
            lines.add("# login:salt:hash");
            for (String login : new TreeSet<>(users.keySet())){
                lines.add(users.get(login).toLine());
            }
            Files.write(tmp, lines, StandardCharsets.UTF_8);
            try {
                Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            }catch (AtomicMoveNotSupportedException e){
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Не вдалося зберегти " + path, e);
        }finally {
            try {
                Files.deleteIfExists(tmp);
            }catch (IOException ignored){ }
        }
    }

    private void load() {
        try {
            List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i).replace("\uFEFF", "");
                if (line.isBlank() || line.startsWith("#")) continue;
                try {
                    User user = User.fromLine(line);
                    if (users.putIfAbsent(user.login(), user) != null)
                        throw new IllegalStateException("рядок " + (i + 1) + ": дублікат логіна " + user.login());
                } catch (IllegalArgumentException e) {
                    throw new IllegalStateException("рядок " + (i + 1) + ": " + e.getMessage(), e);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException("не вдалося прочитати " + path, e);
        }
    }
}
