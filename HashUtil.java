import java.security.MessageDigest;
import java.nio.file.Files;
import java.nio.file.Paths;

public class HashUtil {
    public static String generateHash(String path) throws Exception {
        byte[] data = Files.readAllBytes(Paths.get(path));
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(data);

        StringBuilder sb = new StringBuilder();
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}