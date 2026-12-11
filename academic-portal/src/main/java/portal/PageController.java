package portal;
import com.fasterxml.jackson.core.type.TypeReference; import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpSession; import java.lang.reflect.*; import java.util.*;
import org.springframework.stereotype.Controller; import org.springframework.ui.Model; import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException; import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Server-rendered pages (Thymeleaf). Every action is dispatched through Api's methods, so all role/scope checks in Api apply unchanged. */
@Controller @SuppressWarnings("unchecked")
public class PageController {
  final Api api; final Map<String,Map<String,List<Map<String,Object>>>> panels;
  static final Map<String,String[][]> STATS = Map.of(
    "SUPERADMIN", new String[][]{{"🏫 Schools","/schools"},{"🛡️ Admins","/admins"}},
    "ADMIN", new String[][]{{"👩‍🏫 Teachers","/users?role=TEACHER"},{"🎒 Students","/users?role=STUDENT"},{"🏷️ Classes","/classes"},{"⏳ Pending payments","/payments","status","Pending"},{"📨 Pending leave","/leave","status","Pending"}},
    "TEACHER", new String[][]{{"🏷️ My classes","/classes","distinct","id"},{"🧾 Assignments","/assignments"},{"💰 Salary ready","/salaries","status","Ready"}},
    "STUDENT", new String[][]{{"💳 Dues","/fees","first","due"},{"📝 Marks","/marks"},{"🧾 Assignments","/assignments"},{"🗓️ Attendance","/attendance"}});
  static final Map<String,List<String>> SUGG = Map.of("ADMIN",List.of("How do I add a teacher?","Fees overview","Teacher attendance"),"TEACHER",List.of("My classes","My salary","How do I post marks?"),"STUDENT",List.of("My dues","My attendance","Upcoming assignments","My marks"));

  PageController(Api api) throws Exception { this.api=api; panels=new ObjectMapper().readValue(PageController.class.getResourceAsStream("/panels.json"), new TypeReference<>(){}); }

  /** Calls an Api endpoint by its mapped path (reflection), passing the session's bearer token. */
  Object call(String h, String verb, String path, Map<String,Object> in){
    Map<String,Object> b=new HashMap<>(in); int q=path.indexOf('?');
    if(q>=0){ for(String kv:path.substring(q+1).split("&")){ String[] p=kv.split("="); b.put(p[0],p[1]); } path=path.substring(0,q); }
    for(Method m:Api.class.getDeclaredMethods()){
      String[] v = verb.equals("GET")&&m.isAnnotationPresent(GetMapping.class) ? m.getAnnotation(GetMapping.class).value()
                 : verb.equals("POST")&&m.isAnnotationPresent(PostMapping.class) ? m.getAnnotation(PostMapping.class).value() : null;
      if(v==null||v.length==0||!v[0].equals(path)) continue;
      Parameter[] ps=m.getParameters(); Object[] a=new Object[ps.length];
      for(int i=0;i<ps.length;i++){ Parameter p=ps[i];
        if(p.isAnnotationPresent(RequestHeader.class)) a[i]=h; else if(p.isAnnotationPresent(RequestBody.class)) a[i]=b;
        else { Object x=b.get(p.getName()); if(x!=null&&!x.toString().isBlank()) a[i]=(p.getType()==Long.class||p.getType()==long.class)?(Object)Long.valueOf(x.toString()):x.toString(); } }
      try { m.setAccessible(true); return m.invoke(api,a); }
      catch(InvocationTargetException e){ Throwable c=e.getCause(); throw new RuntimeException(c instanceof ResponseStatusException r ? r.getReason() : String.valueOf(c)); }
      catch(Exception e){ throw new RuntimeException("Invalid input"); }
    }
    throw new RuntimeException("Unknown action "+path);
  }
  List<Map<String,Object>> rows(String h,String path,Map<String,Object> b){ try { return (List<Map<String,Object>>)call(h,"GET",path,b); } catch(RuntimeException e){ return List.of(); } }
  static Map<String,Object> act(String l,String p,String x,String css){ return Map.of("label",l,"path",p,"extra",x,"css",css); }
  List<Map<String,Object>> acts(String role,String path,Map<String,Object> r){
    List<Map<String,Object>> l=new ArrayList<>(); if(!r.containsKey("id")) return l;
    boolean A=role.equals("ADMIN")||role.equals("SUPERADMIN"), T=role.equals("TEACHER"); String st=String.valueOf(r.get("status")); path=path.split("\\?")[0];
    switch(path){
      case "/schools","/admins" -> l.add(act("Delete",path+"/delete","","danger"));
      case "/users" -> { if(!T) l.add(act("Delete","/users/delete","","danger")); }
      case "/courses","/classes" -> { if(A) l.add(act("Delete",path+"/delete","","danger")); }
      case "/payments" -> { if(st.equals("Pending")) l.add(act("Verify","/payments/verify","","good")); }
      case "/leave" -> { if(A&&st.equals("Pending")){ l.add(act("Approve","/leave/decide","decision=Approved","good")); l.add(act("Reject","/leave/decide","decision=Rejected","danger")); } }
      case "/salaries" -> { if(T&&st.equals("Ready")){ l.add(act("Cash","/salaries/collect","method=Cash","good")); l.add(act("Online","/salaries/collect","method=Online","good")); } }
      case "/assignments","/marks" -> { if(T) l.add(act("Delete",path+"/delete","","danger")); }
      case "/announcements" -> { if(!role.equals("STUDENT")) l.add(act("Delete","/announcements/delete","","danger")); }
      default -> {}
    } return l; }
  String label(String k,Map<String,Object> r){ return switch(k){
    case "classId" -> "Grade "+r.get("grade_no")+r.get("section")+" · "+r.get("academic_year");
    case "teacherId","studentId" -> r.get("full_name")+" (#"+r.get("id")+")"; default -> String.valueOf(r.get("name")); }; }
  Map<String,List<Object[]>> opts(String h,String role,Set<String> need){
    Map<String,String> src=Map.of("teacherId","/users?role=TEACHER","studentId","/users?role=STUDENT","courseId","/courses","classId","/classes","schoolId","/schools"); Map<String,List<Object[]>> o=new HashMap<>();
    for(String k:need){ if(!src.containsKey(k)||(role.equals("SUPERADMIN")&&!k.equals("schoolId"))) continue; Set<Object> seen=new HashSet<>(); List<Object[]> l=new ArrayList<>();
      for(var r:rows(h,src.get(k),Map.of())) if(seen.add(r.get("id"))) l.add(new Object[]{r.get("id"),label(k,r)}); o.put(k,l); } return o; }

  @GetMapping("/") String home(HttpSession s, Model m, @RequestParam(defaultValue="Overview") String g, @RequestParam(required=false) Integer c, @RequestParam Map<String,String> q){
    var me=(Map<String,Object>)s.getAttribute("me"); if(me==null) return "index";
    String h="Bearer "+s.getAttribute("tok"), role=(String)me.get("role"); List<Map<String,Object>> notes;
    try { notes=(List<Map<String,Object>>)call(h,"GET","/notifications",Map.of()); } catch(RuntimeException e){ s.invalidate(); return "redirect:/"; }
    List<String> gs=new ArrayList<>(List.of("Overview")); gs.addAll(panels.get(role).keySet()); if(!gs.contains(g)) g="Overview";
    m.addAttribute("me",me); m.addAttribute("groups",gs); m.addAttribute("g",g); m.addAttribute("notes",notes);
    m.addAttribute("unread",notes.stream().filter(n->!Boolean.TRUE.equals(n.get("is_read"))).count());
    m.addAttribute("chat",Optional.ofNullable(s.getAttribute("chat")).orElse(List.of())); m.addAttribute("sugg",SUGG.getOrDefault(role,List.of()));
    Map<String,Object> params=new HashMap<>(q);
    if(g.equals("Overview")){
      List<Object[]> st=new ArrayList<>();
      for(String[] d:STATS.get(role)){ var r=rows(h,d[1],Map.of()); Object v=d.length<3?r.size():d[2].equals("status")?r.stream().filter(x->d[3].equals(x.get("status"))).count()
        :d[2].equals("distinct")?r.stream().map(x->x.get("id")).distinct().count():r.isEmpty()?0:r.get(0).get(d[3]); st.add(new Object[]{d[0],v}); }
      m.addAttribute("stats",st); if(!role.equals("SUPERADMIN")) m.addAttribute("anns",rows(h,"/announcements",Map.of()));
      m.addAttribute("cards",List.of()); m.addAttribute("opts",Map.of()); return "index"; }
    List<Map<String,Object>> cards=new ArrayList<>(); Set<String> names=new HashSet<>(); int i=0;
    for(var src:panels.get(role).get(g)){ var cc=new LinkedHashMap<String,Object>(src); cc.put("idx",i);
      List<Map<String,Object>> fs=new ArrayList<>(); for(var f:(List<Object>)src.getOrDefault("f",List.of())){ var fl=(List<Object>)f; var fm=new HashMap<String,Object>(); fm.put("n",fl.get(0)); fm.put("l",fl.get(1));
        if(fl.get(2) instanceof List) fm.put("options",fl.get(2)); else { fm.put("type",fl.get(2)); if("number".equals(fl.get(2))) names.add((String)fl.get(0)); } fs.add(fm); }
      cc.put("fields",fs);
      if(src.get("get")!=null&&(fs.isEmpty()||(c!=null&&c==i))){ String path=(String)src.get("get"); var r=rows(h,path,params); cc.put("rows",r);
        cc.put("cols",r.isEmpty()?List.of():new ArrayList<>(r.get(0).keySet())); cc.put("racts",r.stream().map(x->acts(role,path,x)).toList()); }
      cards.add(cc); i++; }
    m.addAttribute("cards",cards); m.addAttribute("opts",opts(h,role,names)); return "index"; }

  @PostMapping("/login") String login(@RequestParam String username,@RequestParam String password,HttpSession s,RedirectAttributes ra){
    try { var r=(Map<String,Object>)call(null,"POST","/login",Map.of("username",username,"password",password)); s.setAttribute("tok",r.get("token")); s.setAttribute("me",r); }
    catch(RuntimeException e){ ra.addFlashAttribute("err",e.getMessage()); } return "redirect:/"; }
  @PostMapping("/logout") String logout(HttpSession s){ var t=s.getAttribute("tok"); if(t!=null) api.logout("Bearer "+t); s.invalidate(); return "redirect:/"; }
  @PostMapping("/act") String act(@RequestParam Map<String,String> f,HttpSession s,RedirectAttributes ra){
    if(s.getAttribute("tok")==null) return "redirect:/"; Map<String,Object> b=new HashMap<>(f);
    if(f.getOrDefault("extra","").contains("=")){ String[] kv=f.get("extra").split("=",2); b.put(kv[0],kv[1]); }
    try { call("Bearer "+s.getAttribute("tok"),"POST",f.get("path"),b); ra.addFlashAttribute("msg","✔ Done"); } catch(RuntimeException e){ ra.addFlashAttribute("err",e.getMessage()); }
    return "redirect:/?g="+f.getOrDefault("g","Overview"); }
  @PostMapping("/ai") String ai(@RequestParam(required=false) String message,@RequestParam(defaultValue="Overview") String g,@RequestParam(required=false) String clear,HttpSession s){
    List<String[]> chat=(List<String[]>)s.getAttribute("chat"); if(chat==null||clear!=null) s.setAttribute("chat",chat=new ArrayList<>());
    if(message!=null&&s.getAttribute("tok")!=null){ chat.add(new String[]{"me",message}); String a;
      try { a=(String)((Map<String,Object>)call("Bearer "+s.getAttribute("tok"),"POST","/ai",Map.of("message",message))).get("answer"); } catch(RuntimeException e){ a="⚠ "+e.getMessage(); } chat.add(new String[]{"bot",a}); }
    return "redirect:/?g="+g+"#ai"; }
}
