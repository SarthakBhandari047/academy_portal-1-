package portal;
import java.security.*; import java.util.*; import java.util.concurrent.*;
import javax.crypto.*; import javax.crypto.spec.*;
import org.springframework.beans.factory.annotation.Value; import org.springframework.stereotype.Component;

/** Password hashing (PBKDF2), reversible copy for admin "view password", and bearer-token sessions. */
@Component
public class Sec {
  public record U(long id, Long school, String role) {}
  private final Map<String,U> tokens = new ConcurrentHashMap<>();
  private final SecureRandom rnd = new SecureRandom();
  @Value("${portal.secret}") String secret;
  @Value("${portal.allow-hash-login}") boolean allowHashLogin;

  private byte[] pb(String p, byte[] salt){ try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
      .generateSecret(new PBEKeySpec(p.toCharArray(), salt, 120_000, 256)).getEncoded(); } catch(Exception e){ throw new RuntimeException(e);} }
  private static String b64(byte[] b){ return Base64.getEncoder().encodeToString(b); }

  /** Accepts PLAIN text (hashed here) or an already-hashed "pbkdf2$salt$hash" value (stored as-is). */
  public String hash(String in){
    if(in.startsWith("pbkdf2$")) return in;
    byte[] salt = new byte[16]; rnd.nextBytes(salt);
    return "pbkdf2$"+b64(salt)+"$"+b64(pb(in, salt));
  }
  public boolean verify(String supplied, String stored){
    String[] p = stored.split("\\$"); if(p.length!=3) return false;
    if(supplied.startsWith("pbkdf2$")) return allowHashLogin && MessageDigest.isEqual(supplied.getBytes(), stored.getBytes()); // dev/test only
    return MessageDigest.isEqual(pb(supplied, Base64.getDecoder().decode(p[1])), Base64.getDecoder().decode(p[2]));
  }
  private SecretKeySpec key(){ try { return new SecretKeySpec(MessageDigest.getInstance("SHA-256").digest(secret.getBytes()),"AES"); } catch(Exception e){ throw new RuntimeException(e);} }
  /** Reversible copy so Admin/SuperAdmin can view credentials they manage. null when only a hash was supplied. */
  public String enc(String plain){
    if(plain.startsWith("pbkdf2$")) return null;
    try { byte[] iv = new byte[12]; rnd.nextBytes(iv); Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(Cipher.ENCRYPT_MODE, key(), new GCMParameterSpec(128, iv)); byte[] ct = c.doFinal(plain.getBytes());
      byte[] all = new byte[12+ct.length]; System.arraycopy(iv,0,all,0,12); System.arraycopy(ct,0,all,12,ct.length); return b64(all);
    } catch(Exception e){ throw new RuntimeException(e);} }
  public String dec(String e){
    if(e==null) return "(hash-only; reset to set a viewable password)";
    try { byte[] a = Base64.getDecoder().decode(e); Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, a, 0, 12)); return new String(c.doFinal(a,12,a.length-12));
    } catch(Exception x){ return "(unreadable)"; } }
  public String open(U u){ String t = UUID.randomUUID().toString(); tokens.put(t,u); return t; }
  public U auth(String h){ return h==null||!h.startsWith("Bearer ") ? null : tokens.get(h.substring(7)); }
  public void close(String h){ if(h!=null&&h.startsWith("Bearer ")) tokens.remove(h.substring(7)); }
}
