package portal;
import org.springframework.beans.factory.annotation.Value; import org.springframework.boot.*;
import org.springframework.boot.autoconfigure.SpringBootApplication; import org.springframework.context.annotation.Bean; import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootApplication
public class App {
  public static void main(String[] a){ SpringApplication.run(App.class, a); }
  /** Seeds the default SuperAdmin (plain password hashed by Sec). Credentials documented in README.md */
  @Bean CommandLineRunner seed(JdbcTemplate j, Sec s, @Value("${portal.superadmin.password}") String pw){
    return x -> { if(j.queryForObject("select count(*) from users where role='SUPERADMIN'", Integer.class)==0)
      j.update("insert into users(role,username,full_name,password_hash,password_enc) values('SUPERADMIN','superadmin','Default Super Admin',?,?)", s.hash(pw), s.enc(pw)); };
  }
}
