import java.nio.file.*;
import static java.nio.file.StandardWatchEventKinds.*;
import java.util.HashMap;
import java.time.LocalDateTime;
import java.io.FileWriter;
import java.net.InetAddress;

public class Main {

    static HashMap<String, String> fileHashes = new HashMap<>();

    // 🔥 ALERT SYSTEM
    public static void alert(String level, String msg) {
        try {
            String time = LocalDateTime.now().toString();
            String user = System.getProperty("user.name");
            String ip = "127.0.0.1"; // safe display
            String log = "[" + level + "] " + msg +
                    " | Time: " + time +
                    " | User: " + user +
                    " | System IP: " + ip;

            System.out.println("\n" + log);

            // Save log
            FileWriter fw = new FileWriter("logs.txt", true);
            fw.write(log + "\n");
            fw.close();

            // GUI popup
            Dashboard.show(log);

        } catch (Exception e) {
            System.out.println("Error in alert");
        }
    }

    // 🔐 BACKUP
    public static void backupFile(Path file) throws Exception {
        Path backupDir = Paths.get("backup");
        if (!Files.exists(backupDir))
            Files.createDirectory(backupDir);

        Path target = backupDir.resolve(file.getFileName());
        Files.copy(file, target, StandardCopyOption.REPLACE_EXISTING);
    }

    // 🔁 RESTORE
    public static void restoreFile(Path file) throws Exception {
        Path backupFile = Paths.get("backup/" + file.getFileName());

        if (Files.exists(backupFile)) {
            Files.copy(backupFile, file, StandardCopyOption.REPLACE_EXISTING);
            alert("CRITICAL", "File restored: " + file.getFileName());
        }
    }

    public static void main(String[] args) throws Exception {

        // 🔥 START NETWORK MONITOR (THREAD)
        new Thread(() -> NetworkMonitor.start()).start();

        Path folder = Paths.get("./security_logs");

        // Initial scan
        DirectoryStream<Path> files = Files.newDirectoryStream(folder);
        for (Path file : files) {
            String hash = HashUtil.generateHash(file.toString());
            fileHashes.put(file.getFileName().toString(), hash);

            backupFile(file); // backup initially
        }

        System.out.println("System Started... Monitoring");

        WatchService watcher = FileSystems.getDefault().newWatchService();
        folder.register(watcher, ENTRY_CREATE, ENTRY_MODIFY, ENTRY_DELETE);

        int modifyCount = 0;

        while (true) {
            WatchKey key = watcher.take();

            for (WatchEvent<?> event : key.pollEvents()) {

                String type = event.kind().name();
                Path fileName = (Path) event.context();
                Path fullPath = folder.resolve(fileName);

                if (type.equals("ENTRY_MODIFY")) {

                    if (!Files.isRegularFile(fullPath))
                        continue; // 🔥 skip folder
                    String newHash = HashUtil.generateHash(fullPath.toString());
                    String oldHash = fileHashes.get(fileName.toString());

                    if (oldHash != null && !newHash.equals(oldHash)) {
                        alert("HIGH", "File TAMPERED: " + fileName);
                        restoreFile(fullPath);
                    }

                    fileHashes.put(fileName.toString(), newHash);

                    modifyCount++;
                    if (modifyCount > 5) {
                        alert("CRITICAL", "Suspicious activity detected!");
                        modifyCount = 0;
                    }
                }

                if (type.equals("ENTRY_CREATE")) {

                    if (Files.isRegularFile(fullPath)) { // 🔥 important
                        alert("LOW", "File Created: " + fileName);
                        backupFile(fullPath);
                    }
                }

                if (type.equals("ENTRY_DELETE")) {
                    alert("MEDIUM", "File Deleted: " + fileName);
                }
            }

            key.reset();
        }
    }
}