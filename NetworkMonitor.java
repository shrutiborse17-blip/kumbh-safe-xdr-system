import java.net.ServerSocket;
import java.net.Socket;

public class NetworkMonitor {
    public static void start() {
        try {
            ServerSocket server = new ServerSocket(9999);
            System.out.println("Network Monitor Started on port 9999...");

            while (true) {
                Socket client = server.accept();

                String ip = client.getInetAddress().getHostAddress();
                System.out.println("[NETWORK ALERT] Connection from IP: " + ip);

                if (!ip.startsWith("192.168")) {
                    System.out.println("[CRITICAL] Unknown IP detected: " + ip);
                }

                client.close();
            }
        } catch (Exception e) {
            System.out.println("Network error: " + e.getMessage());
        }
    }
}