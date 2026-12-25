package model;

public final class User {
    private final String login;
    private final PasswordRecord password;

    public User(String login, PasswordRecord password){
        if (login == null || !login.matches("[a-z0-9._-]{3,32}")){
            throw new IllegalArgumentException("некоректний логін");
        }

        if (password == null){
            throw new IllegalArgumentException("запис пароля не може бути null");
        }

        this.login = login;
        this.password = password;
    }

    public String login(){
        return login;
    }

    public PasswordRecord password(){
        return password;
    }

    public String toLine(){
        return login + ":" + password.saltBase64() + ":" + password.hashBase64();
    }

    public static User fromLine(String line){
        if(line == null){
            throw new IllegalArgumentException("рядок не може бути null");
        }

        String[] parts = line.split(":", -1);
        if (parts.length != 3){
            throw new IllegalArgumentException("очікується 3 поля: login, salt, hash");
        }
        PasswordRecord record = PasswordRecord.fromBase64(parts[1], parts[2]);
        return new User(parts[0], record);
    }
    @Override
    public String toString() {
        return "User[login=" + login + ", " + password + "]";
    }
}
