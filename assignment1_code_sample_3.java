import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.sql.*;
import java.util.Scanner;

public class VulnerableApp {

    // Read DB connection details from environment variables to avoid hardcoding secrets in the repo
    private static final String DB_URL = System.getenv("DB_URL");
    private static final String DB_USER = System.getenv("DB_USER");
    private static final String DB_PASSWORD = System.getenv("DB_PASSWORD");

    public static String getUserInput() {
        Scanner scanner = new Scanner(System.in);
        System.out.print("Enter your name: ");
        String input = scanner.nextLine();
        // Basic input validation / sanitization: allow only letters and spaces, and limit length
        if (input == null) {
            return "";
        }
        input = input.replaceAll("[^a-zA-Z\\s]", ""); // remove unexpected characters
        if (input.length() > 100) {
            input = input.substring(0, 100);
        }
        return input;
    }

    public static void sendEmail(String to, String subject, String body) {
        /*
         * Avoid passing user-controlled data into a shell command string.
         * Use ProcessBuilder to invoke the 'mail' command and write the body to its stdin.
         * This prevents shell interpretation/injection of the parameters.
         */
        try {
            ProcessBuilder pb = new ProcessBuilder("mail", "-s", subject, to);
            Process proc = pb.start();

            try (OutputStream os = proc.getOutputStream()) {
                if (body != null) {
                    os.write(body.getBytes());
                }
                os.flush();
            }

            // Wait for process to complete (optional)
            proc.waitFor();

        } catch (Exception e) {
            System.out.println("Error sending email: " + e.getMessage());
        }
    }

    public static String getData() {
        StringBuilder result = new StringBuilder();
        try {
            // Use HTTPS to avoid transmitting sensitive data over plaintext HTTP
            URL url = new URL("https://insecure-api.com/get-data");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);

            InputStream inputStream = conn.getInputStream();
            BufferedReader reader = new BufferedReader(new InputStreamReader(inputStream));
            String line;

            while ((line = reader.readLine()) != null) {
                result.append(line);
            }

            reader.close();
        } catch (Exception e) {
            System.out.println("Error fetching data: " + e.getMessage());
        }

        return result.toString();
    }

    public static void saveToDb(String data) {
        /*
         * Use a parameterized PreparedStatement to avoid SQL injection.
         * DB credentials are read from environment variables above.
         */
        String query = "INSERT INTO mytable (column1, column2) VALUES (?, ?)";
        if (DB_URL == null || DB_USER == null || DB_PASSWORD == null) {
            System.out.println("Database credentials are not set in environment variables. Aborting save.");
            return;
        }

        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
             PreparedStatement pstmt = conn.prepareStatement(query)) {

            pstmt.setString(1, data);
            pstmt.setString(2, "Another Value");

            pstmt.executeUpdate();
            System.out.println("Data saved to database.");

        } catch (SQLException e) {
            System.out.println("Database error: " + e.getMessage());
        }
    }

    public static void main(String[] args) {
        String userInput = getUserInput();
        String data = getData();
        saveToDb(data);
        sendEmail("admin@example.com", "User Input", userInput);
    }
}
