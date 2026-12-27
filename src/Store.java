package fgpauth;

import com.yubico.webauthn.*;
import com.yubico.webauthn.data.*;
import java.util.*;
import java.sql.*;
import java.security.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class Store implements CredentialRepository {
    static Connection open() throws SQLException {
        try { Class.forName("com.mysql.cj.jdbc.Driver"); }
        catch (ClassNotFoundException e) { throw new SQLException(e); }
        return DriverManager.getConnection(System.getenv().getOrDefault("FG_URL",
            "jdbc:mysql://localhost:3306/fgpauth"), System.getenv("FG_USER"), System.getenv("FG_PASSWORD"));
    }
    static PreparedStatement bind(Connection db,String sql,Object... args) throws SQLException {
        var ps=db.prepareStatement(sql);
        for(int i=0;i<args.length;i++) ps.setObject(i+1,args[i]);
        return ps;
    }
    interface Mapper<T> { T map(ResultSet r) throws SQLException; }
    static <T> Set<T> query(String sql,Mapper<T> map,Object... args) {
        var rows=new LinkedHashSet<T>();
        try(var db=open(); var ps=bind(db,sql,args); var rs=ps.executeQuery()){
            while(rs.next()) rows.add(map.map(rs));
            return rows;
        } catch(SQLException e){ throw new IllegalStateException(e); }
    }
    static int execute(String sql,Object... args) throws SQLException {
        try(var db=open();var ps=bind(db,sql,args)){return ps.executeUpdate();}
    }
    static final SecureRandom RNG=new SecureRandom();
    static byte[] random(int n){byte[] b=new byte[n]; RNG.nextBytes(b);return b;}
    static byte[] derive(String password,byte[] salt) throws GeneralSecurityException {
        var spec=new PBEKeySpec(password.toCharArray(),salt,600000,256);
        try{return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();}
        finally{spec.clearPassword();}
    }
    static String hash(String password) throws GeneralSecurityException {
        byte[] salt=random(16);
        var enc=Base64.getEncoder();
        return enc.encodeToString(salt)+"."+enc.encodeToString(derive(password,salt));
    }
    static boolean matches(String password,String hash) throws GeneralSecurityException {
        var dec=Base64.getDecoder();
        int split=hash.indexOf('.');
        return MessageDigest.isEqual(derive(password,dec.decode(hash.substring(0,split))),
                dec.decode(hash.substring(split+1)));
    }
    record User(long id,String name,String email,String hash,ByteArray handle){}
    static Optional<User> user(String email){
        return query("SELECT * FROM users WHERE email=?",r->new User(r.getLong("id"),
            r.getString("name"),r.getString("email"),r.getString("password_hash"),
            new ByteArray(r.getBytes("user_handle"))),email).stream().findFirst();
    }
    static final String JOIN=" FROM webauthn_credentials c JOIN users u ON u.id=c.user_id ";
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String email){
        return query("SELECT credential_id"+JOIN+"WHERE email=?",r->
            PublicKeyCredentialDescriptor.builder().id(new ByteArray(r.getBytes(1))).build(),email);
    }
    public Optional<ByteArray> getUserHandleForUsername(String email){
        return user(email).map(User::handle);
    }
    public Optional<String> getUsernameForUserHandle(ByteArray handle){
        return query("SELECT email FROM users WHERE user_handle=?",r->r.getString(1),
            handle.getBytes()).stream().findFirst();
    }
    public Set<RegisteredCredential> lookupAll(ByteArray id){
        return query("SELECT user_handle, public_key, signature_count"+JOIN+"WHERE credential_id=?",
            r->RegisteredCredential.builder().credentialId(id).userHandle(new ByteArray(r.getBytes(1)))
                .publicKeyCose(new ByteArray(r.getBytes(2))).signatureCount(r.getLong(3)).build(),id.getBytes());
    }
    public Optional<RegisteredCredential> lookup(ByteArray id,ByteArray handle){
        return lookupAll(id).stream().filter(c->handle.equals(c.getUserHandle())).findFirst();
    }
}
