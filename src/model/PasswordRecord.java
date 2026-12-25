package model;

import java.util.Base64;

public final class PasswordRecord {
    public static final int SALT_BYTES = 16;
    public static final int HASH_BYTES = 32;

    private final byte[] salt;
    private final byte[] hash;

    public PasswordRecord(byte[] salt, byte[] hash){
        if(salt == null || salt.length != SALT_BYTES){
            throw new IllegalArgumentException("сіль має бути " + SALT_BYTES + " байт");
        }

        if(hash == null || hash.length != HASH_BYTES){
            throw new IllegalArgumentException("хеш має бути " + HASH_BYTES + " байт");
        }

        this.salt = salt.clone();
        this.hash = hash.clone();
    }

    public byte[] salt(){
        return salt.clone();
    }

    public byte[] hash(){
        return hash.clone();
    }

    public String saltBase64(){
        return Base64.getEncoder().encodeToString(salt);
    }

    public String hashBase64(){
        return Base64.getEncoder().encodeToString(hash);
    }

    public static PasswordRecord fromBase64(String saltBase64, String hashBase64){
        if (saltBase64 == null || hashBase64 == null) {
            throw new IllegalArgumentException("Base64-рядки не можуть бути null");
        }
        Base64.Decoder decoder = Base64.getDecoder();

        byte[] salt;
        byte[] hash;
        try{
            salt = decoder.decode(saltBase64);
            hash = decoder.decode(hashBase64);
        }catch (IllegalArgumentException e){
            throw new IllegalArgumentException("некоректний Base64 у записі пароля", e);
        }
        return new PasswordRecord(salt, hash);
    }

    @Override
    public String toString() {
        return "PasswordRecord[salt=" + salt.length + "B, hash=" + hash.length + "B]";
    }

}
