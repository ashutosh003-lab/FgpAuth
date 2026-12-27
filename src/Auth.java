package fgpauth;

import com.yubico.webauthn.*;
import com.yubico.webauthn.data.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;
import java.io.*;
import java.sql.*;
import java.util.*;
import static fgpauth.Store.*;

@WebServlet("/api/*")
public class Auth extends HttpServlet {
    private static final long serialVersionUID=1L;
    private static final String ORIGIN="http://localhost:8080";
    private final Store store=new Store();
    private final RelyingParty rp=RelyingParty.builder()
        .identity(RelyingPartyIdentity.builder().id("localhost").name("FgpAuth").build())
        .credentialRepository(store).origins(Set.of(ORIGIN)).build();
    record Pending(String operation,String email,String json,long expiry){}
    private static String field(HttpServletRequest req,String name){
        return Objects.toString(req.getParameter(name),"");
    }
    private static void signedIn(HttpServletRequest req,User u){
        req.getSession().invalidate();
        HttpSession session=req.getSession(true);
        session.setMaxInactiveInterval(900);
        session.setAttribute("userName",u.name());
        session.setAttribute("userEmail",u.email());
    }
    private static void reject(HttpServletResponse res,int code) throws IOException{
        res.setStatus(code);
        res.getWriter().write("{\"success\":false}");
    }
    @Override protected void doPost(HttpServletRequest req,HttpServletResponse res)throws IOException{
        res.setContentType("application/json;charset=UTF-8");
        res.setHeader("Cache-Control","no-store");
        req.setCharacterEncoding("UTF-8");
        if(!ORIGIN.equals(req.getHeader("Origin")) || !"1".equals(req.getHeader("X-FgpAuth"))){
            reject(res,403);return;
        }
        if(req.getContentLengthLong()>131072){reject(res,413);return;}
        var s=req.getSession();
        String op=Objects.toString(req.getPathInfo(),"");
        String email=field(req,"email").strip().toLowerCase(Locale.ROOT);
        String password=field(req,"password");
        String current=(String)s.getAttribute("userEmail");
        try{
            switch(op){
                case "/signup" -> {
                    String name=field(req,"name").strip();
                    if(name.isEmpty() || name.length()>80 || email.length()>254 ||
                       !email.matches("[^@\\s]+@[^@\\s]+") || password.length()<12 || password.length()>256){
                        reject(res,400);return;
                    }
                    execute("INSERT INTO users(name,email,password_hash,user_handle) VALUES(?,?,?,?)",
                        name,email,hash(password),random(32));
                }
                case "/logout" -> s.invalidate();
                case "/password" -> {
                    var u=user(email).orElseThrow();
                    if(!matches(password,u.hash())){reject(res,401);return;}
                    signedIn(req,u);
                }
                case "/register/start" -> {
                    var u=user(Objects.requireNonNull(current)).orElseThrow();
                    if(!matches(password,u.hash())){reject(res,401);return;}
                    var identity=UserIdentity.builder().name(u.email()).displayName(u.name()).id(u.handle()).build();
                    var opts=rp.startRegistration(StartRegistrationOptions.builder().user(identity)
                        .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                            .userVerification(UserVerificationRequirement.REQUIRED).build()).build());
                    s.setAttribute("pending",new Pending("/register/finish",current,opts.toJson(),System.currentTimeMillis()+120000));
                    res.getWriter().write(opts.toCredentialsCreateJson());return;
                }
                case "/login/start" -> {
                    if(store.getCredentialIdsForUsername(email).isEmpty()){reject(res,401);return;}
                    var opts=rp.startAssertion(StartAssertionOptions.builder().username(email)
                        .userVerification(UserVerificationRequirement.REQUIRED).build());
                    s.setAttribute("pending",new Pending("/login/finish",email,opts.toJson(),System.currentTimeMillis()+120000));
                    res.getWriter().write(opts.toCredentialsGetJson());return;
                }
                case "/register/finish","/login/finish" -> {
                    Pending p;
                    synchronized(s){
                        p=(Pending)s.getAttribute("pending");
                        s.removeAttribute("pending");
                    }
                    if(p==null || !op.equals(p.operation()) || System.currentTimeMillis()>p.expiry()){
                        reject(res,400);return;
                    }
                    var u=user(p.email()).orElseThrow();
                    byte[] bytes=req.getInputStream().readNBytes(131073);
                    if(bytes.length>131072){reject(res,413);return;}
                    String body=new String(bytes,java.nio.charset.StandardCharsets.UTF_8);
                    if(op.equals("/register/finish")){
                        if(!u.email().equals(current)){reject(res,403);return;}
                        var result=rp.finishRegistration(FinishRegistrationOptions.builder()
                            .request(PublicKeyCredentialCreationOptions.fromJson(p.json()))
                            .response(PublicKeyCredential.parseRegistrationResponseJson(body)).build());
                        execute("INSERT INTO webauthn_credentials(user_id,credential_id,public_key,signature_count) VALUES(?,?,?,?)",
                            u.id(),result.getKeyId().getId().getBytes(),result.getPublicKeyCose().getBytes(),result.getSignatureCount());
                    } else {
                        var result=rp.finishAssertion(FinishAssertionOptions.builder()
                            .request(AssertionRequest.fromJson(p.json()))
                            .response(PublicKeyCredential.parseAssertionResponseJson(body)).build());
                        if(!result.isSuccess() || !u.email().equals(result.getUsername())){
                            reject(res,401);return;
                        }
                        long count=result.getSignatureCount();
                        if(execute("UPDATE webauthn_credentials SET signature_count=?,last_used=CURRENT_TIMESTAMP "+
                            "WHERE user_id=? AND credential_id=? AND (signature_count<? OR (signature_count=0 AND ?=0))",
                            count,u.id(),result.getCredential().getCredentialId().getBytes(),count,count)!=1){
                            reject(res,401);return;
                        }
                        signedIn(req,u);
                    }
                }
                default -> {reject(res,404);return;}
            }
            res.getWriter().write("{\"success\":true}");
        }catch(SQLIntegrityConstraintViolationException e){reject(res,409);}
        catch(NoSuchElementException e){reject(res,401);}
        catch(Exception e){
            log("Request failed "+op+" "+e.getClass().getSimpleName());
            reject(res,e instanceof SQLException || e.getCause() instanceof SQLException ? 503 : 400);
        }
    }
}
